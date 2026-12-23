//! HTTP endpoint, per-IP weighted rate limiter (`handle_request_rate_limiter`),
//! `user_ip` extractor, `/info` HTTP router, timing, localhost access,
//! future-resume state, and snapshot-guard invariants observed in node #115 `info_server`:
//! - `/info` & `Web /info` (`0x605aec`, `0x2aedea1`)
//! - `0x2e3ed10..0x2e414d3` (`router.rs`, `handler.rs`, `handle_request.rs`, `user_ip.rs`)
//! - 55-entry per-request weight table verified in `RE-015-node115-info-api-identity-batch-10`
//! - `0x2979780` (Info API future resume state byte `+0x18`)
//! - `0x29698d0` (conditional second-query tag dispatch)
//! - `0x2a52620` & `0x2a3ceb0` (per-query `S+0x6a8` snapshot reader-count guard)

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use crate::handler::{
    validate_request_fields, InfoApiServer, InfoHttpResponse, RateLimiterMetricSample,
};
use crate::request::{parse_info_request_kind, InfoRequestKind};

/// HTTP POST route path observed at `.rodata` `0x605aec`.
pub const INFO_HTTP_PATH: &str = "/info";

/// Service banner label observed at `.rodata` `0x605af1`.
pub const WEB_INFO_SERVICE_LABEL: &str = "Web /info";

/// Rate-limiter metric cell label observed at `.rodata` `0x644408` and passed in `0x2e3fd4b`.
pub const HANDLE_REQUEST_RATE_LIMITER: &str = "handle_request_rate_limiter";

/// HTTP status codes materialized by the `/info` router and handler.
pub const HTTP_STATUS_OK: u16 = 200;
pub const HTTP_STATUS_NOT_FOUND: u16 = 404;
pub const HTTP_STATUS_METHOD_NOT_ALLOWED: u16 = 405;
pub const HTTP_STATUS_TOO_MANY_REQUESTS: u16 = 429;
pub const HTTP_STATUS_INTERNAL_ERROR: u16 = 500;

/// Default sliding-window weight budget per IP per 60-second window.
pub const DEFAULT_RATE_LIMIT_WEIGHT_BUDGET: u64 = 1_200;

/// Default sliding-window duration in milliseconds (60 seconds).
pub const DEFAULT_RATE_LIMIT_WINDOW_MS: u64 = 60_000;

/// Exact 55-entry base request weight table indexed by `InfoRequestKind::discriminant()`
/// (`0..=54`), authenticated directly from node #115 `.rodata`
/// (`RE-015-node115-info-api-identity-batch-9` / `batch-10`).
pub const INFO_REQUEST_WEIGHTS: [u64; 55] = [
    60, // 0: fileSnapshot
    20, // 1: webData2
    60, // 2: webData3
    20, // 3: meta
    20, // 4: spotMeta
    20, // 5: outcomeMeta
    20, // 6: outcomeDeployerLimits
    2,  // 7: clearinghouseState
    2,  // 8: spotClearinghouseState
    20, // 9: openOrders
    2,  // 10: exchangeStatus
    20, // 11: frontendOpenOrders
    20, // 12: activeAssetData
    20, // 13: maxMarketOrderNtls
    20, // 14: vaultSummaries
    20, // 15: userVaultEquities
    20, // 16: leadingVaults
    2,  // 17: extraAgents
    20, // 18: subAccounts
    20, // 19: subAccounts2
    20, // 20: userFees
    20, // 21: userRateLimit
    20, // 22: spotDeployState
    20, // 23: spotPairDeployAuctionStatus
    20, // 24: perpDeployAuctionStatus
    20, // 25: votes
    20, // 26: delegations
    20, // 27: delegatorSummary
    20, // 28: maxBuilderFee
    20, // 29: userToMultiSigSigners
    60, // 30: userRole
    20, // 31: perpsAtOpenInterestCap
    20, // 32: perpDexLimits
    60, // 33: validatorL1Votes
    20, // 34: marginTable
    60, // 35: perpDexs
    20, // 36: allPerpMetas
    20, // 37: userDexAbstraction
    20, // 38: perpDexStatus
    20, // 39: borrowLendUserState
    20, // 40: borrowLendReserveState
    60, // 41: allBorrowLendReserveStates
    20, // 42: userAbstraction
    20, // 43: perpAnnotation
    20, // 44: perpCategories
    20, // 45: perpConciseAnnotations
    20, // 46: tokenAnnotation
    20, // 47: tokenConciseAnnotations
    20, // 48: settledOutcome
    20, // 49: settledQuestion
    20, // 50: approvedBuilders
    20, // 51: gossipPriorityAuctionStatus
    60, // 52: outcomeTemplates
    20, // 53: aqav2InterestHistory
    20, // 54: userStarState
];

/// Return the node #115 base weight (`2`, `20`, or `60`) for `kind`.
#[must_use]
pub const fn request_weight(kind: InfoRequestKind) -> u64 {
    INFO_REQUEST_WEIGHTS[kind.discriminant() as usize]
}

/// Dormant inner-future sleep duration (`0x3f8cac083126e979`, `0.014` seconds) stored at
/// `0x2e3fd79` in `0x2e3ed10`. In node #115 the gating flag `bpl` at `0x2e3fd51` is always 0.
pub const USER_IP_INNER_SLEEP_SECS: f64 = 0.014;
pub const USER_IP_INNER_SLEEP_BITS: u64 = 0x3f8c_ac08_3126_e979;

/// Exact elapsed-seconds sanitization performed by `0x2e3fca7..0x2e3fd2b` before passing
/// the duration to `handle_request_rate_limiter`:
/// - negative durations (clock tag != 0) map to `0.0`
/// - `+inf` (compared against `0x459010`) and non-finite values map to `0.0`
#[must_use]
pub fn sanitize_elapsed_secs(elapsed_secs: f64) -> f64 {
    if !elapsed_secs.is_finite() || elapsed_secs < 0.0 {
        0.0
    } else {
        elapsed_secs
    }
}

/// Client IP modeling `info_server/src/user_ip.rs`: the TCP socket peer.
///
/// Node #115 contains no proxy client-IP header name as text (no
/// `x-forwarded-for`, `cf-connecting-ip`, `x-real-ip`, ...), and it does
/// contain `axum::extract::connect_info::ConnectInfo<SocketAddr>`. See
/// `research/work-items/RE-015-node115-info-api-user-ip-headers`. The
/// client is therefore the socket peer, and request headers never name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UserIp(pub IpAddr);

impl UserIp {
    /// The client IP of a request whose TCP socket peer is `peer_ip`.
    #[must_use]
    pub const fn from_peer(peer_ip: IpAddr) -> Self {
        Self(peer_ip)
    }

    #[must_use]
    pub const fn ip(self) -> IpAddr {
        self.0
    }

    /// True iff the resolved address is exactly `127.0.0.1` or `::1` (`0x2976aaf`).
    #[must_use]
    pub fn is_localhost(self) -> bool {
        crate::service::is_localhost(self.0)
    }
}

/// Decision returned by [`InfoRequestRateLimiter::check_and_record`] when a request is admitted.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RateLimitAdmitted {
    pub user_ip: UserIp,
    pub weight: u64,
    pub used_weight: u64,
    pub remaining_weight: u64,
    pub metric: RateLimiterMetricSample,
}

/// Rejection returned by [`InfoRequestRateLimiter::check_and_record`] when a client IP exceeds
/// its sliding-window weight budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitExceeded {
    pub user_ip: UserIp,
    pub weight: u64,
    pub used_weight: u64,
    pub budget: u64,
}

/// Per-IP sliding-window weighted rate limiter wired under `handle_request_rate_limiter`
/// (`0x644408`) using node #115's 55-entry weight table ([`INFO_REQUEST_WEIGHTS`]).
#[derive(Clone, Debug)]
pub struct InfoRequestRateLimiter {
    budget: u64,
    window_ms: u64,
    entries: BTreeMap<IpAddr, VecDeque<(u64, u64)>>,
    last_metric: Option<RateLimiterMetricSample>,
    /// `now_ms` of the last expired-entry sweep, if any.
    last_sweep_ms: Option<u64>,
}

/// Map size above which [`InfoRequestRateLimiter`] sweeps the
/// expired queues of absent addresses.
const SWEEP_MIN_ENTRIES: usize = 1024;

impl Default for InfoRequestRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_RATE_LIMIT_WEIGHT_BUDGET, DEFAULT_RATE_LIMIT_WINDOW_MS)
    }
}

impl InfoRequestRateLimiter {
    /// Construct a per-IP weighted limiter with `budget` weight units per `window_ms` milliseconds.
    #[must_use]
    pub fn new(budget: u64, window_ms: u64) -> Self {
        Self {
            budget,
            window_ms: window_ms.max(1),
            entries: BTreeMap::new(),
            last_metric: None,
            last_sweep_ms: None,
        }
    }

    #[must_use]
    pub const fn budget(&self) -> u64 {
        self.budget
    }

    #[must_use]
    pub const fn window_ms(&self) -> u64 {
        self.window_ms
    }

    #[must_use]
    pub const fn last_metric(&self) -> Option<RateLimiterMetricSample> {
        self.last_metric
    }

    fn prune_and_sum(&mut self, ip: IpAddr, now_ms: u64) -> u64 {
        let ip = canonical_rate_limit_ip(ip);
        let Some(q) = self.entries.get_mut(&ip) else {
            return 0;
        };
        if let Some(cutoff) = now_ms.checked_sub(self.window_ms) {
            // Filter the whole queue, not just the front: `now_ms` is
            // caller-supplied, so a clock step backwards records an
            // older charge behind a newer one, and a front-only prune
            // then breaks on the newer entry and keeps counting the
            // expired charge behind it for the rest of the window.
            q.retain(|&(ts, _)| ts > cutoff);
        }
        // A charge dated after `now_ms` (recorded before a clock
        // step backwards) has not been spent in the window ending
        // at `now_ms` yet: counting it blocks present requests for
        // the whole step plus the window, the same future-dated
        // reuse the role cache refuses. Keep the entry -- it counts
        // again once time catches up, and the retain above still
        // expires it from its own timestamp -- but do not sum it
        // into the present window.
        let used = q
            .iter()
            .filter(|&&(ts, _)| ts <= now_ms)
            .map(|&(_, w)| w)
            .fold(0u64, u64::saturating_add);
        if q.is_empty() {
            // Drop the per-IP entry once its window has drained (or it
            // never held a charge): retaining an empty queue for every
            // address ever seen -- including addresses a caller merely
            // queried or that were rejected over budget -- grows the
            // map without bound as distinct client IPs rotate through.
            self.entries.remove(&ip);
        }
        used
    }

    /// Current weight consumed by `ip` within the active sliding window at `now_ms`.
    #[must_use]
    pub fn used_weight(&mut self, ip: IpAddr, now_ms: u64) -> u64 {
        self.prune_and_sum(ip, now_ms)
    }

    /// Drop entries whose whole window has expired once the map is
    /// large. `prune_and_sum` only drains the address being queried,
    /// so a client that never returns keeps its (expired) queue in
    /// the map forever and distinct rotating IPs grow it without
    /// bound. The sweep is O(n), so it runs only past a size
    /// threshold and at most once per window (or after the clock
    /// moves a whole window away from the last sweep, in either
    /// direction): more than `SWEEP_MIN_ENTRIES` live clients do not
    /// make every request pay for a full scan, and the map stays
    /// bounded by the clients seen in about two windows.
    fn sweep_expired_entries(&mut self, now_ms: u64) {
        if self.entries.len() <= SWEEP_MIN_ENTRIES {
            return;
        }
        if self
            .last_sweep_ms
            .is_some_and(|last| now_ms.abs_diff(last) < self.window_ms)
        {
            return;
        }
        let Some(cutoff) = now_ms.checked_sub(self.window_ms) else {
            return;
        };
        self.last_sweep_ms = Some(now_ms);
        self.entries.retain(|_, q| {
            q.retain(|&(ts, _)| ts > cutoff);
            !q.is_empty()
        });
    }

    /// Check whether `user_ip` has sufficient budget for `kind` at `now_ms`, charge its
    /// `#115` weight, and record a sanitized `handle_request_rate_limiter` timing sample.
    pub fn check_and_record(
        &mut self,
        user_ip: UserIp,
        kind: InfoRequestKind,
        now_ms: u64,
        elapsed_secs: f64,
    ) -> Result<RateLimitAdmitted, RateLimitExceeded> {
        let weight = request_weight(kind);
        self.sweep_expired_entries(now_ms);
        let ip = canonical_rate_limit_ip(user_ip.0);
        let used = self.prune_and_sum(ip, now_ms);
        let metric = RateLimiterMetricSample {
            metric_label: HANDLE_REQUEST_RATE_LIMITER,
            kind,
            sanitized_elapsed_secs: sanitize_elapsed_secs(elapsed_secs),
        };
        self.last_metric = Some(metric);
        let next = used.saturating_add(weight);
        if next > self.budget {
            return Err(RateLimitExceeded {
                user_ip,
                weight,
                used_weight: used,
                budget: self.budget,
            });
        }
        self.entries
            .entry(ip)
            .or_default()
            .push_back((now_ms, weight));
        Ok(RateLimitAdmitted {
            user_ip,
            weight,
            used_weight: next,
            remaining_weight: self.budget - next,
            metric,
        })
    }
}

/// Rate-limiter bucket key for `ip`: an IPv4-mapped IPv6 address
/// (`::ffff:203.0.113.7`, as a dual-stack socket or a proxy header
/// spells it) is the same client as the plain IPv4 form, so keying
/// the limiter on the raw `IpAddr` gives that client two buckets and
/// twice the budget by alternating spellings. The deprecated
/// IPv4-compatible spelling (`::203.0.113.7`, which a proxy header
/// can still carry) names the same client again, so it shares the
/// bucket too; `::` and `::1` keep their own, as they are not the
/// IPv4 unspecified/loopback addresses. Only the limiter key is
/// canonicalized; `UserIp` itself and the localhost gate keep the
/// address as presented (`::ffff:127.0.0.1` is still not localhost
/// there).
fn canonical_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let segments = v6.segments();
            // The well-known NAT64 prefix (`64:ff9b::/96`) and the
            // IPv4-translated prefix (`::ffff:0:0/96`) embed the
            // same IPv4 client in the last 32 bits, so a client
            // reaching the limiter through a NAT64/SIIT translator
            // and directly would otherwise hold two buckets.
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                || segments[..6] == [0x64, 0xff9b, 1, 0, 0, 0]
                || segments[..6] == [0, 0, 0, 0, 0xffff, 0]
            {
                return IpAddr::V4(Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                ));
            }
            // The local-use NAT64 prefix (`64:ff9b:1::/48`,
            // RFC 8215) embeds the same IPv4 client split around
            // the zero "u" octet (RFC 6052): the first two octets
            // in bits 48..64, the third in bits 72..80 and the
            // fourth in bits 80..88, so a client reaching the
            // limiter through a local NAT64 translator and directly
            // over IPv4 would otherwise hold two buckets and twice
            // the budget by alternating spellings, the same split
            // the well-known-prefix arm above closes. A non-zero
            // "u" octet is not an embedded address and keeps its
            // own bucket.
            if segments[..3] == [0x64, 0xff9b, 1]
                && segments[4] >> 8 == 0
                && (segments[5] & 0xff) == 0
                && segments[6] == 0
                && segments[7] == 0
            {
                return IpAddr::V4(Ipv4Addr::new(
                    (segments[3] >> 8) as u8,
                    segments[3] as u8,
                    segments[4] as u8,
                    (segments[5] >> 8) as u8,
                ));
            }
            // A 6to4 address (`2002::/16`, RFC 3056) embeds the
            // site's IPv4 address in bits 16..48, so a client
            // reaching the limiter through its 6to4 relay and
            // directly over IPv4 would otherwise hold two buckets
            // and twice the budget by alternating spellings, the
            // same split the NAT64/translated arms above close.
            if segments[0] == 0x2002 {
                return IpAddr::V4(Ipv4Addr::new(
                    (segments[1] >> 8) as u8,
                    segments[1] as u8,
                    (segments[2] >> 8) as u8,
                    segments[2] as u8,
                ));
            }
            // A Teredo address (`2001:0000::/32`, RFC 4380) carries
            // the client's external IPv4 address in the last 32
            // bits, XORed with all ones, so a client reaching the
            // limiter through a Teredo tunnel and directly over
            // IPv4 would otherwise hold two buckets and twice the
            // budget by alternating spellings, the same split the
            // NAT64/translated arms above close.
            if segments[0] == 0x2001 && segments[1] == 0 {
                return IpAddr::V4(Ipv4Addr::new(
                    !(segments[6] >> 8) as u8,
                    !segments[6] as u8,
                    !(segments[7] >> 8) as u8,
                    !segments[7] as u8,
                ));
            }
            // An ISATAP interface identifier (`0000:5efe:a.b.c.d`,
            // or `0200:5efe:a.b.c.d` when the IPv4 address is
            // public, RFC 5214) embeds the client's IPv4 address in
            // the last 32 bits under any prefix, so a client
            // reaching the limiter through its ISATAP tunnel and
            // directly over IPv4 would otherwise hold two buckets
            // and twice the budget by alternating spellings, the
            // same split the NAT64/translated arms above close.
            if (segments[4] == 0 || segments[4] == 0x0200) && segments[5] == 0x5efe {
                return IpAddr::V4(Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                ));
            }
            // A 6over4 address (`fe80::a.b.c.d`, RFC 2529) embeds the
            // client's IPv4 address in the low 32 bits of the
            // link-local interface identifier, so a client reaching
            // the limiter through its 6over4 virtual link and
            // directly over IPv4 would otherwise hold two buckets
            // and twice the budget by alternating spellings, the
            // same split the ISATAP arm above closes. `fe80::` and
            // `fe80::1` embed no IPv4 client and keep their own
            // buckets, as do link-local addresses with a non-zero
            // subnet or identifier above the embedded address.
            if segments[0] == 0xfe80
                && segments[1..6] == [0; 5]
                && !(segments[6] == 0 && segments[7] <= 1)
            {
                return IpAddr::V4(Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                ));
            }
            if segments[..6] == [0; 6] && !(segments[6] == 0 && segments[7] <= 1) {
                return IpAddr::V4(Ipv4Addr::new(
                    (segments[6] >> 8) as u8,
                    segments[6] as u8,
                    (segments[7] >> 8) as u8,
                    segments[7] as u8,
                ));
            }
            ip
        }
        IpAddr::V4(_) => ip,
    }
}

/// Offline pure-std `/info` HTTP router wiring `user_ip`, `handle_request_rate_limiter`,
/// localhost gating (`fileSnapshot`), and all 55 `InfoRequestKind` variants via [`InfoApiServer`].
#[derive(Clone, Debug)]
pub struct InfoHttpRouter {
    pub server: InfoApiServer,
    pub rate_limiter: InfoRequestRateLimiter,
}

impl InfoHttpRouter {
    #[must_use]
    pub fn new(server: InfoApiServer, rate_limiter: InfoRequestRateLimiter) -> Self {
        Self {
            server,
            rate_limiter,
        }
    }

    /// Route a single HTTP request (`method`, `path`, raw JSON `body`) with
    /// caller-supplied socket `peer_ip`, `now_ms`, and `elapsed_secs`.
    pub fn route(
        &mut self,
        method: &str,
        path: &str,
        peer_ip: IpAddr,
        body: &[u8],
        now_ms: u64,
        elapsed_secs: f64,
    ) -> InfoHttpResponse {
        if path != INFO_HTTP_PATH {
            return InfoHttpResponse {
                status: HTTP_STATUS_NOT_FOUND,
                body: r#"{"error":"not found"}"#.to_string(),
            };
        }
        if method != "POST" {
            return InfoHttpResponse {
                status: HTTP_STATUS_METHOD_NOT_ALLOWED,
                body: r#"{"error":"method not allowed"}"#.to_string(),
            };
        }
        // The rate limiter and the `fileSnapshot` localhost gate (the
        // only use `handle_post` makes of its address) both see the
        // socket peer.
        let user_ip = UserIp::from_peer(peer_ip);
        let kind = match parse_info_request_kind(body) {
            Ok(k) => k,
            Err(_) => {
                // Delegate parse error formatting to InfoApiServer for consistent 422 responses.
                return self.server.handle_post(peer_ip, body, elapsed_secs);
            }
        };
        // Deserialization precedes the handler in the node, and the
        // rate limiter sits inside the handler: a body whose declared
        // fields are missing or mistyped is a 422 that never reaches
        // the limiter, exactly like the syntax/unknown-`type` errors
        // delegated above. Charging it first would spend the client's
        // budget (60 for `fileSnapshot`) on a request the node
        // refuses before the handler runs. Delegate to `handle_post`
        // so the 422 body and request counting stay as they are.
        if validate_request_fields(kind, body).is_err() {
            return self.server.handle_post(peer_ip, body, elapsed_secs);
        }
        if let Err(rej) = self
            .rate_limiter
            .check_and_record(user_ip, kind, now_ms, elapsed_secs)
        {
            return InfoHttpResponse {
                status: HTTP_STATUS_TOO_MANY_REQUESTS,
                body: format!(
                    r#"{{"error":"rate limit exceeded","metric":"{HANDLE_REQUEST_RATE_LIMITER}","weight":{},"usedWeight":{},"budget":{}}}"#,
                    rej.weight, rej.used_weight, rej.budget
                ),
            };
        }
        self.server.handle_post(peer_ip, body, elapsed_secs)
    }
}

/// Access decision for `InfoRequestKind` requests given the peer IP address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestAccess {
    Allowed,
    RejectedNotLocalhost,
}

/// Whether `fileSnapshot` may write its file: only for `127.0.0.1` and `::1` (`0x2976aaf`).
///
/// The node still replies to the other requests; see [`crate::service::file_snapshot`].
#[must_use]
pub fn check_request_access(kind: InfoRequestKind, peer_ip: IpAddr) -> RequestAccess {
    if kind.requires_localhost() && !crate::service::is_localhost(peer_ip) {
        RequestAccess::RejectedNotLocalhost
    } else {
        RequestAccess::Allowed
    }
}

/// Exact resume-state byte (`+0x18`) of the Info API future at `0x2979780`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FutureResumeState {
    Initial = 0,
    Completed = 1,
    Panicked = 2,
}

/// Exact panic message emitted when resuming a future in state `1` (`0x46f2ed`, len 35).
pub const PANIC_RESUMED_AFTER_COMPLETION: &str = "`async fn` resumed after completion";

/// Exact panic message emitted when resuming a future in state `2` (`0x46f310`, len 34).
pub const PANIC_RESUMED_AFTER_PANICKING: &str = "`async fn` resumed after panicking";

impl FutureResumeState {
    #[must_use]
    pub const fn resume_panic_message(self) -> Option<&'static str> {
        match self {
            Self::Initial => None,
            Self::Completed => Some(PANIC_RESUMED_AFTER_COMPLETION),
            Self::Panicked => Some(PANIC_RESUMED_AFTER_PANICKING),
        }
    }
}

/// First-stage tag dispatch decision observed in `0x29698d0` (`abci_state_info_handler.rs:714`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstStageDecision {
    /// Tag `0`: skip second query, emit outer tag `2` with saved first-stage payload.
    SkipSecondEmitTag2,
    /// Tag `1`: construct and poll the second query future.
    PollSecondQuery,
    /// Tags `2` or `3`: short-circuit directly to outer tag `3`.
    ShortCircuitTag3,
    /// Tag `4`: pending, preserve first future with continuation `3`.
    PendingContinuation3,
}

/// Classify a first-stage result tag (`result+0xc0`) per `0x29698d0`.
#[must_use]
pub const fn classify_first_stage_tag(tag: u32) -> Option<FirstStageDecision> {
    match tag {
        0 => Some(FirstStageDecision::SkipSecondEmitTag2),
        1 => Some(FirstStageDecision::PollSecondQuery),
        2 | 3 => Some(FirstStageDecision::ShortCircuitTag3),
        4 => Some(FirstStageDecision::PendingContinuation3),
        _ => None,
    }
}

/// Atomic reader-count guard protocol observed at `S+0x6a8` in `0x2a52620` and `0x2a3ceb0`.
///
/// - Fast-path acquire increments the guard word by `READER_STEP` (`16`) iff bit 3 is clear
///   and `word < READER_LIMIT` (`usize::MAX - 15`, unsigned `-16`).
/// - Release subtracts `READER_STEP` (`16`) and wakes waiters iff `(old & WAKE_MASK) == WAKE_MATCH`
///   (`(old & !13) == 18`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotGuardWord(pub u64);

impl SnapshotGuardWord {
    pub const READER_STEP: u64 = 16;
    pub const DISALLOWED_BIT: u64 = 1 << 3;
    pub const READER_LIMIT: u64 = u64::MAX - 15;
    pub const WAKE_MASK: u64 = !13u64;
    pub const WAKE_MATCH: u64 = 18;

    /// Attempt fast-path read-guard acquisition. Returns `None` when the slow path (`0x5bb1a60`)
    /// is required.
    #[must_use]
    pub const fn try_acquire_fast(self) -> Option<Self> {
        if (self.0 & Self::DISALLOWED_BIT) != 0 || self.0 >= Self::READER_LIMIT {
            None
        } else {
            Some(Self(self.0 + Self::READER_STEP))
        }
    }

    /// Release one reader count (`lock xadd -16`), returning `(new_word, should_wake)`.
    #[must_use]
    pub const fn release(self) -> (Self, bool) {
        let should_wake = (self.0 & Self::WAKE_MASK) == Self::WAKE_MATCH;
        (Self(self.0.wrapping_sub(Self::READER_STEP)), should_wake)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drained_or_unseen_ips_leave_no_rate_limiter_entry() {
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        // Querying an unseen IP records nothing.
        assert_eq!(limiter.used_weight(ip, 1_000), 0);
        assert!(limiter.entries.is_empty());
        // A charge inside the window is retained...
        limiter
            .check_and_record(UserIp(ip), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        assert_eq!(limiter.used_weight(ip, 60_999), 20);
        assert_eq!(limiter.entries.len(), 1);
        // ...and dropped once the window has drained past it.
        assert_eq!(limiter.used_weight(ip, 61_001), 0);
        assert!(limiter.entries.is_empty());
        // A first request rejected over budget leaves no entry either.
        let mut tight = InfoRequestRateLimiter::new(2, 60_000);
        assert!(tight
            .check_and_record(UserIp(ip), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        assert!(tight.entries.is_empty());
    }

    #[test]
    fn expired_charge_behind_a_newer_one_is_pruned_after_a_clock_step_back() {
        let mut limiter = InfoRequestRateLimiter::new(40, 60_000);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        limiter
            .check_and_record(UserIp(ip), InfoRequestKind::Meta, 100_000, 0.0)
            .unwrap();
        // Clock steps back: this older charge lands behind the newer one.
        limiter
            .check_and_record(UserIp(ip), InfoRequestKind::Meta, 0, 0.0)
            .unwrap();
        // At 100_001 the t=0 charge is outside the 60s window even
        // though the queue front (t=100_000) is not.
        assert_eq!(limiter.used_weight(ip, 100_001), 20);
        assert_eq!(limiter.entries[&ip].len(), 1);
    }

    #[test]
    fn a_future_dated_charge_does_not_block_after_a_clock_step_back() {
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        limiter
            .check_and_record(UserIp(ip), InfoRequestKind::Meta, 100_000, 0.0)
            .unwrap();
        // Clock steps back to 0: the t=100_000 charge is not spent
        // in the present window, so it neither shows in the used
        // weight nor blocks a present request over the 20 budget.
        assert_eq!(limiter.used_weight(ip, 0), 0);
        assert_eq!(limiter.entries.len(), 1);
        limiter
            .check_and_record(UserIp(ip), InfoRequestKind::Meta, 0, 0.0)
            .unwrap();
        // Once time catches up the future charge counts again (the
        // t=0 charge has expired by then), and it expires from its
        // own timestamp one window later.
        assert_eq!(limiter.used_weight(ip, 100_001), 20);
        assert_eq!(limiter.used_weight(ip, 160_001), 0);
        assert!(limiter.entries.is_empty());
    }

    #[test]
    fn ipv4_mapped_and_plain_ipv4_share_one_rate_limit_bucket() {
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        limiter
            .check_and_record(UserIp(mapped), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the mapped charge: one bucket, so
        // the second Meta (weight 20) is over the 20 budget instead
        // of opening a second bucket with a fresh budget.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.used_weight(mapped, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter.entries.contains_key(&plain));
        let rejected = limiter.check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0);
        assert!(rejected.is_err());
        // A genuine IPv6 client keeps its own bucket, and the
        // localhost gate still sees the mapped form as presented.
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(limiter.used_weight(v6, 1_000), 0);
        assert!(!UserIp("::ffff:127.0.0.1".parse().unwrap()).is_localhost());
    }

    #[test]
    fn sixover4_and_plain_ipv4_share_one_rate_limit_bucket() {
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        let embedded: IpAddr = "fe80::203.0.113.7".parse().unwrap();
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(embedded), plain);
        limiter
            .check_and_record(UserIp(embedded), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the 6over4 charge: one bucket, so
        // the second Meta (weight 20) is over the 20 budget instead
        // of opening a second bucket with a fresh budget.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter.entries.contains_key(&plain));
        assert!(limiter
            .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        // Link-local addresses that embed no IPv4 client keep their
        // own buckets.
        for v6 in ["fe80::", "fe80::1", "fe80:0:0:1::203.0.113.7", "fe80::1:203.0.113.7"] {
            let ip: IpAddr = v6.parse().unwrap();
            assert_eq!(canonical_rate_limit_ip(ip), ip, "{v6}");
        }
    }

    #[test]
    fn ipv4_compatible_and_plain_ipv4_share_one_rate_limit_bucket() {
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        let compatible: IpAddr = "::203.0.113.7".parse().unwrap();
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        limiter
            .check_and_record(UserIp(compatible), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the compatible-spelling charge: one
        // bucket, so the second Meta (weight 20) is over the 20
        // budget instead of opening a second bucket.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.used_weight(compatible, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter.entries.contains_key(&plain));
        assert!(limiter
            .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        // `::` and `::1` are not IPv4 addresses in compatible dress:
        // they keep their own buckets, distinct from 0.0.0.0/0.0.0.1.
        for v6 in ["::", "::1"] {
            let ip: IpAddr = v6.parse().unwrap();
            assert_eq!(canonical_rate_limit_ip(ip), ip, "{v6}");
        }
    }

    #[test]
    fn expired_entries_of_absent_ips_are_swept_once_the_map_is_large() {
        let mut limiter = InfoRequestRateLimiter::new(1_000, 60_000);
        for i in 0..1025u32 {
            limiter
                .entries
                .insert(IpAddr::V4(Ipv4Addr::from(i)), VecDeque::from([(0, 1)]));
        }
        // One still-live entry must survive the sweep.
        let live: IpAddr = "10.0.0.1".parse().unwrap();
        limiter.entries.insert(live, VecDeque::from([(119_000, 1)]));
        let newcomer: IpAddr = "203.0.113.7".parse().unwrap();
        limiter
            .check_and_record(UserIp(newcomer), InfoRequestKind::Meta, 120_000, 0.0)
            .unwrap();
        assert_eq!(limiter.entries.len(), 2);
        assert!(limiter.entries.contains_key(&live));
        assert!(limiter.entries.contains_key(&newcomer));
    }

    #[test]
    fn the_expired_entry_sweep_runs_at_most_once_per_window() {
        let mut limiter = InfoRequestRateLimiter::new(1_000, 60_000);
        let fill = |limiter: &mut InfoRequestRateLimiter| {
            for i in 0..1025u32 {
                limiter
                    .entries
                    .insert(IpAddr::V4(Ipv4Addr::from(i)), VecDeque::from([(0, 1)]));
            }
        };
        let client: IpAddr = "203.0.113.7".parse().unwrap();
        fill(&mut limiter);
        limiter
            .check_and_record(UserIp(client), InfoRequestKind::Meta, 120_000, 0.0)
            .unwrap();
        assert_eq!(limiter.entries.len(), 1);
        // Within the same window a large map is not rescanned on
        // every request: the refilled expired entries stay put.
        fill(&mut limiter);
        limiter
            .check_and_record(UserIp(client), InfoRequestKind::Meta, 179_999, 0.0)
            .unwrap();
        assert_eq!(limiter.entries.len(), 1026);
        // A whole window after the last sweep it runs again.
        limiter
            .check_and_record(UserIp(client), InfoRequestKind::Meta, 180_000, 0.0)
            .unwrap();
        assert_eq!(limiter.entries.len(), 1);
        // A clock step back by a whole window does not suspend the
        // sweep until time catches up with the last one.
        fill(&mut limiter);
        limiter
            .check_and_record(UserIp(client), InfoRequestKind::Meta, 120_000, 0.0)
            .unwrap();
        assert_eq!(limiter.entries.len(), 1);
    }

    #[test]
    fn nat64_and_translated_spellings_share_the_plain_ipv4_bucket() {
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        for spelling in ["64:ff9b::203.0.113.7", "::ffff:0:203.0.113.7"] {
            let embedded: IpAddr = spelling.parse().unwrap();
            assert_eq!(canonical_rate_limit_ip(embedded), plain, "{spelling}");
            let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
            limiter
                .check_and_record(UserIp(embedded), InfoRequestKind::Meta, 1_000, 0.0)
                .unwrap();
            // The plain spelling sees the embedded-spelling charge:
            // one bucket, so a second Meta is over the 20 budget
            // instead of opening a second bucket.
            assert_eq!(limiter.used_weight(plain, 1_000), 20, "{spelling}");
            assert_eq!(limiter.entries.len(), 1, "{spelling}");
            assert!(limiter
                .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
                .is_err());
        }
        // A neighbouring prefix that merely resembles NAT64 keeps
        // its own IPv6 bucket.
        let other: IpAddr = "64:ff9c::203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(other), other);
    }

    #[test]
    fn a_deserialize_failure_is_not_charged_to_the_rate_limiter() {
        use crate::handler::{InfoApiServer, InfoStateSnapshot};
        use global_constants::ChainName;

        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let mut router = InfoHttpRouter::new(
            InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0)),
            InfoRequestRateLimiter::new(20, 60_000),
        );
        // The required dex field is decoded before either variant is charged.
        for body in [
            &br#"{"type":"perpDexLimits"}"#[..],
            br#"{"type":"perpDexLimits","dex":null}"#,
            br#"{"type":"perpDexStatus"}"#,
            br#"{"type":"perpDexStatus","dex":null}"#,
        ] {
            let response = router.route("POST", INFO_HTTP_PATH, peer, body, 1_000, 0.0);
            assert_eq!(response.status, 422);
            assert_eq!(router.rate_limiter.used_weight(peer, 1_000), 0);
        }
        // `meta` weighs 20, the whole budget: if the mistyped-`dex`
        // 422 were charged, the well-formed retry would be a 429.
        let rejected = router.route(
            "POST",
            INFO_HTTP_PATH,
            peer,
            br#"{"type":"meta","dex":123}"#,
            1_000,
            0.0,
        );
        assert_eq!(rejected.status, 422);
        assert_eq!(router.rate_limiter.used_weight(peer, 1_000), 0);
        let admitted = router.route(
            "POST",
            INFO_HTTP_PATH,
            peer,
            br#"{"type":"meta"}"#,
            1_000,
            0.0,
        );
        assert_eq!(admitted.status, HTTP_STATUS_OK);
        // The admitted request is charged exactly once.
        let limited = router.route(
            "POST",
            INFO_HTTP_PATH,
            peer,
            br#"{"type":"meta"}"#,
            1_000,
            0.0,
        );
        assert_eq!(limited.status, HTTP_STATUS_TOO_MANY_REQUESTS);
    }

    #[test]
    fn the_localhost_gate_and_rate_limiter_see_the_socket_peer() {
        use crate::handler::{InfoApiServer, InfoStateSnapshot};
        use global_constants::ChainName;

        let body: &[u8] = br#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"includeHeightInOutput":false,"outPath":"snap.bin"}"#;
        let router = || {
            InfoHttpRouter::new(
                InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0)),
                InfoRequestRateLimiter::new(1_200, 60_000),
            )
        };
        // A remote socket peer gets the non-localhost `null` and is
        // charged the `fileSnapshot` weight (60).
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let mut router_remote = router();
        let reply = router_remote.route("POST", INFO_HTTP_PATH, remote, body, 1_000, 0.0);
        assert_eq!((reply.status, reply.body.as_str()), (HTTP_STATUS_OK, "null"));
        assert_eq!(router_remote.rate_limiter.used_weight(remote, 1_000), 60);
        // A local socket peer passes the gate and reaches dispatch
        // (500 for the unloaded state in this snapshot).
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let mut router_local = router();
        let reply = router_local.route("POST", INFO_HTTP_PATH, local, body, 1_000, 0.0);
        assert_eq!(reply.status, HTTP_STATUS_INTERNAL_ERROR);
        assert_eq!(UserIp::from_peer(local), UserIp(local));
    }
    #[test]
    fn six_to_four_spelling_shares_the_plain_ipv4_bucket() {
        // 2002:cb00:7107::/48 is the 6to4 prefix of 203.0.113.7.
        let embedded: IpAddr = "2002:cb00:7107::1".parse().unwrap();
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(embedded), plain);
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        limiter
            .check_and_record(UserIp(embedded), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the 6to4 charge: one bucket, so a
        // second Meta is over the 20 budget instead of opening a
        // second bucket.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter
            .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        // A neighbouring prefix that merely resembles 6to4 keeps
        // its own IPv6 bucket.
        let other: IpAddr = "2003:cb00:7107::1".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(other), other);
    }

    #[test]
    fn teredo_spelling_shares_the_plain_ipv4_bucket() {
        // The last 32 bits are 203.0.113.7 XOR ffffffff (34ff:8ef8).
        let embedded: IpAddr = "2001:0:4136:e378:8000:63bf:34ff:8ef8".parse().unwrap();
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(embedded), plain);
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        limiter
            .check_and_record(UserIp(embedded), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the Teredo charge: one bucket, so
        // a second Meta is over the 20 budget instead of opening a
        // second bucket.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter
            .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        // A neighbouring 2001::/32 that is not Teredo (here the
        // benchmarking prefix 2001:0002::/48) keeps its own bucket.
        let other: IpAddr = "2001:2::34ff:8ef8".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(other), other);
    }

    #[test]
    fn isatap_spelling_shares_the_plain_ipv4_bucket() {
        // 203.0.113.7 is cb00:7107; both ISATAP identifier forms
        // (0000:5efe and the public-address 0200:5efe) embed it.
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        for spelling in ["fe80::5efe:cb00:7107", "2001:db8:1:2:200:5efe:cb00:7107"] {
            let embedded: IpAddr = spelling.parse().unwrap();
            assert_eq!(canonical_rate_limit_ip(embedded), plain, "{spelling}");
        }
        let embedded: IpAddr = "fe80::5efe:cb00:7107".parse().unwrap();
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        limiter
            .check_and_record(UserIp(embedded), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the ISATAP charge: one bucket, so
        // a second Meta is over the 20 budget instead of opening a
        // second bucket.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter
            .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        // A neighbouring identifier that is not ISATAP keeps its
        // own IPv6 bucket.
        let other: IpAddr = "fe80::5eff:cb00:7107".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(other), other);
    }

    #[test]
    fn local_nat64_spelling_shares_the_plain_ipv4_bucket() {
        // 203.0.113.7 under 64:ff9b:1::/48 is
        // 64:ff9b:1:cb00:71:700:: (cb00, then the zero "u" octet
        // with 71, then 07 in the high octet of the next group).
        let embedded: IpAddr = "64:ff9b:1:cb00:71:700::".parse().unwrap();
        let plain: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(embedded), plain);
        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        limiter
            .check_and_record(UserIp(embedded), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // The plain spelling sees the local NAT64 charge: one
        // bucket, so a second Meta is over the 20 budget instead
        // of opening a second bucket.
        assert_eq!(limiter.used_weight(plain, 1_000), 20);
        assert_eq!(limiter.entries.len(), 1);
        assert!(limiter
            .check_and_record(UserIp(plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        // A non-zero "u" octet is not an RFC 6052 embedding and
        // keeps its own IPv6 bucket.
        let other: IpAddr = "64:ff9b:1:cb00:171:700::".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(other), other);
    }

    #[test]
    fn local_nat64_slash96_suffix_and_isatap_do_not_collapse_to_zero() {
        let a_nat64: IpAddr = "64:ff9b:1::203.0.113.7".parse().unwrap();
        let a_plain: IpAddr = "203.0.113.7".parse().unwrap();
        let b_nat64: IpAddr = "64:ff9b:1::198.51.100.1".parse().unwrap();
        let b_plain: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(a_nat64), a_plain);
        assert_eq!(canonical_rate_limit_ip(b_nat64), b_plain);

        let mut limiter = InfoRequestRateLimiter::new(20, 60_000);
        limiter
            .check_and_record(UserIp(a_nat64), InfoRequestKind::Meta, 1_000, 0.0)
            .unwrap();
        // Plain IPv4 shares client A's bucket; distinct client B keeps its own.
        assert!(limiter
            .check_and_record(UserIp(a_plain), InfoRequestKind::Meta, 1_000, 0.0)
            .is_err());
        assert!(limiter
            .check_and_record(UserIp(b_nat64), InfoRequestKind::Meta, 1_000, 0.0)
            .is_ok());

        // Non-zero 40-bit suffix violates RFC 6052 §2.2 /48 embedding.
        let non_zero_suffix: IpAddr = "64:ff9b:1:cb00:71:700::1".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(non_zero_suffix), non_zero_suffix);

        // ISATAP under 64:ff9b:1::/48 must fall through to the ISATAP arm.
        let isatap: IpAddr = "64:ff9b:1::5efe:203.0.113.7".parse().unwrap();
        assert_eq!(canonical_rate_limit_ip(isatap), a_plain);
    }

}
