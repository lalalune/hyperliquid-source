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

/// Client IP extractor modeling `info_server/src/user_ip.rs`.
///
/// Inspects `cf-connecting-ip`, then the first hop of `x-forwarded-for`, then the
/// RFC 7239 `Forwarded` header, then `x-real-ip`, then `fastly-client-ip`, then `fly-client-ip`, then `cloudfront-viewer-address`, then `x-nf-client-connection-ip`, then `x-azure-clientip`, then `x-appengine-user-ip`, then `ali-cdn-real-ip`, then `x-cluster-client-ip`, falling back to the TCP socket peer address if none of those
/// headers carries a valid IP address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UserIp(pub IpAddr);

impl UserIp {
    /// Resolve the client IP from HTTP request headers and socket `peer_ip`.
    #[must_use]
    pub fn from_headers<'a>(
        peer_ip: IpAddr,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        let mut cf_ip: Option<IpAddr> = None;
        let mut xff_ip: Option<IpAddr> = None;
        let mut forwarded_ip: Option<IpAddr> = None;
        let mut real_ip: Option<IpAddr> = None;
        let mut fastly_ip: Option<IpAddr> = None;
        let mut fly_ip: Option<IpAddr> = None;
        let mut cloudfront_ip: Option<IpAddr> = None;
        let mut netlify_ip: Option<IpAddr> = None;
        let mut azure_ip: Option<IpAddr> = None;
        let mut appengine_ip: Option<IpAddr> = None;
        let mut ali_cdn_ip: Option<IpAddr> = None;
        let mut cluster_client_ip: Option<IpAddr> = None;
        for (name, value) in headers {
            // First valid value wins for each header, as with a
            // header map lookup: a later duplicate must not replace
            // the client IP the rate limiter charges.
            if name.eq_ignore_ascii_case("cf-connecting-ip") && cf_ip.is_none() {
                // The same authority spellings the forwarded-for
                // scan accepts: a proxy in front of Cloudflare can
                // carry `[2001:db8::1]:443` or `203.0.113.8:1234`
                // here too, and a bare `IpAddr` parse rejects both,
                // silently demoting the client to the forwarded-for
                // hop or the socket peer. The quoted and zone-id
                // spellings keep their own parser first.
                cf_ip = parse_cf_connecting_ip(value.trim()).or_else(|| parse_forwarded_hop(value));
            } else if name.eq_ignore_ascii_case("x-forwarded-for") && xff_ip.is_none() {
                // First *valid* hop wins, as with cf-connecting-ip
                // above: proxies prepend placeholders such as
                // `unknown` for hops they cannot name, and stopping
                // at that first entry charges the rate limiter to the
                // socket peer (the proxy) for every such client
                // instead of to the client named by the next hop.
                xff_ip = value.split(',').find_map(parse_forwarded_hop);
            } else if name.eq_ignore_ascii_case("forwarded") && forwarded_ip.is_none() {
                // RFC 7239 `Forwarded` is the standardized spelling
                // some proxies send instead of `x-forwarded-for`;
                // ignoring it charges the socket peer (the proxy)
                // for every client behind such a hop. It stays a
                // fallback: a valid cf/x-forwarded-for value still
                // wins exactly as before. As the standardized
                // multi-hop spelling of x-forwarded-for it ranks
                // directly after it, above the single-IP vendor
                // headers below.
                forwarded_ip = parse_forwarded_header(value);
            } else if name.eq_ignore_ascii_case("x-real-ip") && real_ip.is_none() {
                // nginx's `x-real-ip` carries a single client IP, so it reuses the
                // cf-connecting-ip spelling parser (quotes/zone). It ranks
                // below cf/xff/Forwarded, which name the client more specifically,
                // and above the socket peer (the proxy) for every client
                // behind such a proxy.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    real_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("fastly-client-ip") && fastly_ip.is_none() {
                // Fastly's `fastly-client-ip` carries a single client IP, so it reuses the
                // cf-connecting-ip spelling parser (quotes/zone). It ranks
                // below cf/xff/x-real-ip, which name the client more
                // specifically, and above the socket peer (the proxy) for
                // every client behind such a proxy.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    fastly_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("fly-client-ip") && fly_ip.is_none() {
                // Fly Proxy sets `fly-client-ip` to the single client IP it
                // accepted the connection from, so it reuses the
                // cf-connecting-ip spelling parser (quotes/zone). It ranks
                // below cf/xff/x-real-ip/fastly-client-ip, which name the
                // client more specifically, and above the socket peer (the
                // Fly proxy) for every client behind it.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    fly_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("cloudfront-viewer-address")
                && cloudfront_ip.is_none()
            {
                // CloudFront's `cloudfront-viewer-address` carries the
                // viewer IP and source port (`198.51.100.10:46532`, and
                // `2001:db8::1:46532` for IPv6), so it needs the port
                // stripped before parsing. It ranks below the headers
                // above, which name the client more specifically, and
                // above the socket peer (the CloudFront edge) for every
                // viewer behind it.
                if let Some(ip) = parse_cloudfront_viewer_address(value.trim()) {
                    cloudfront_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("x-nf-client-connection-ip")
                && netlify_ip.is_none()
            {
                // Netlify sets `x-nf-client-connection-ip` to the single
                // client IP of the connection (its documented client-IP
                // header for functions/proxied requests), so it reuses
                // the cf-connecting-ip spelling parser (quotes/zone). It
                // ranks below the headers above, which name the client
                // more specifically, and above the socket peer (the
                // Netlify edge) for every client behind it.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    netlify_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("x-azure-clientip")
                && azure_ip.is_none()
            {
                // Azure Front Door sets `x-azure-clientip` to the single
                // client IP it determined for the request, already
                // stripped of the port, so it reuses the cf-connecting-ip
                // spelling parser (quotes/zone). It ranks below the
                // headers above, which name the client more specifically,
                // and above the socket peer (the Front Door edge) for
                // every client behind it.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    azure_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("x-appengine-user-ip")
                && appengine_ip.is_none()
            {
                // Google App Engine sets `x-appengine-user-ip` to the single
                // client IP of the request it forwards, so it reuses the
                // cf-connecting-ip spelling parser (quotes/zone). It ranks
                // below the headers above, which name the client more
                // specifically, and above the socket peer (the App Engine
                // frontend) for every client behind it.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    appengine_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("ali-cdn-real-ip")
                && ali_cdn_ip.is_none()
            {
                // Alibaba Cloud CDN sets `ali-cdn-real-ip` to the client IP it accepted the connection from. It carries a single client IP, so it reuses
                // the cf-connecting-ip spelling parser (quotes/zone).
                // It ranks below the headers above, which name the
                // client more specifically, and above the socket peer
                // (the proxy edge) for every client behind it.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    ali_cdn_ip = Some(ip);
                }
            } else if name.eq_ignore_ascii_case("x-cluster-client-ip") && cluster_client_ip.is_none() {
                // Cluster front proxies set `x-cluster-client-ip` to the single client IP they accepted the connection from, so it reuses the
                // cf-connecting-ip spelling parser (quotes/zone). It
                // ranks below the headers above, which name the client
                // more specifically, and above the socket peer (the
                // proxy edge) for every client behind it.
                if let Some(ip) = parse_cf_connecting_ip(value.trim()) {
                    cluster_client_ip = Some(ip);
                }
            }
        }
        Self(
            cf_ip
                .or(xff_ip)
                .or(forwarded_ip)
                .or(real_ip)
                .or(fastly_ip)
                .or(fly_ip)
                .or(cloudfront_ip)
                .or(netlify_ip)
                .or(azure_ip)
                .or(appengine_ip)
                .or(ali_cdn_ip)
                .or(cluster_client_ip)
                .unwrap_or(peer_ip),
        )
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

/// Parse a `cf-connecting-ip` value that may carry an RFC 6874 zone
/// identifier (`fe80::1%eth0`, or the URI form `fe80::1%25eth0`): a
/// proxy on a link-local hop spells the client that way, and a bare
/// `IpAddr` parse rejects the zone, so the header was ignored and
/// the rate limiter charged the `x-forwarded-for` hop (or the socket
/// peer) instead of the client Cloudflare named. The zone names the
/// proxy's interface, not the client, so it is dropped; it must
/// still be a non-empty zone id, and a zone on an IPv4 literal stays
/// unparseable, so an invalid value still falls through as before.
fn parse_cf_connecting_ip(text: &str) -> Option<IpAddr> {
    // Some proxies carry the RFC 7239 quoted-string spelling into
    // `cf-connecting-ip` (`"203.0.113.8"`, `"fe80::1%eth0"`): a
    // bare parse rejects the quotes, so the header was ignored and
    // the rate limiter charged the `x-forwarded-for` hop (or the
    // socket peer) instead of the client Cloudflare named. Only a
    // matched pair of quotes is stripped; an unmatched quote stays
    // unparseable as before.
    let text = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .map_or(text, str::trim);
    parse_ip_with_zone(text)
}

/// Parse an IP literal that may carry an RFC 6874 zone identifier
/// (`fe80::1%eth0`, or the URI form `fe80::1%25eth0`): a proxy on a
/// link-local hop spells the client that way, and a bare `IpAddr`
/// parse rejects the zone, so the first-valid-hop scan skipped the
/// client it names and charged the next hop (or the socket peer)
/// instead. The zone names the proxy's interface, not the client,
/// so it is dropped; it must still be a non-empty zone id, and a
/// zone on an IPv4 literal stays unparseable.
fn parse_ip_with_zone(text: &str) -> Option<IpAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(ip);
    }
    let (addr, zone) = text.split_once('%')?;
    // `%25` is the percent-encoded `%` of the URI form.
    let zone = zone.strip_prefix("25").unwrap_or(zone);
    if zone.is_empty()
        || !zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    {
        return None;
    }
    addr.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Parse a `cloudfront-viewer-address` value: viewer IP plus source
/// port. IPv4 and bracketed IPv6 reuse the forwarded-hop parser; a
/// bare IPv6 viewer arrives as `2001:db8::1:46532`, where the last
/// segment is the port, so strip a valid `u16` port and parse the
/// remainder. Anything else stays unparseable and falls through.
fn parse_cloudfront_viewer_address(text: &str) -> Option<IpAddr> {
    // Strip the port first: a bare IPv6 viewer with a short numeric
    // port (`2001:db8::8:1234`) is itself a valid IPv6 literal, so
    // parsing the whole value first would charge a wrong address.
    if let Some((host, port)) = text.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    parse_forwarded_hop(text)
}

/// Parse one `x-forwarded-for` hop. Some proxies spell the hop as an
/// authority -- a bracketed IPv6 literal with an optional port
/// (`[2001:db8::1]:443`) or an IPv4 address with a port
/// (`203.0.113.8:1234`) -- and a bare `IpAddr` parse rejects both,
/// so the first-valid-hop scan skipped the client it names and
/// charged the next hop (or the socket peer) instead. A port, when
/// present, must still be a valid `u16`; anything else stays
/// unparseable and the scan moves on as before.
fn parse_forwarded_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    // Some proxies carry the RFC 7239 quoted-string spelling into
    // `x-forwarded-for` (`"203.0.113.8"`, `"[2001:db8::1]:443"`):
    // a bare parse rejects the quotes, so the first-valid-hop scan
    // skipped the client it names and charged the next hop (or the
    // socket peer) instead. Only a matched pair of quotes is
    // stripped; an unmatched quote stays unparseable as before.
    let hop = hop
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .map_or(hop, str::trim);
    if let Some(ip) = parse_ip_with_zone(hop) {
        return Some(ip);
    }
    if let Some(rest) = hop.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let ip = parse_ip_with_zone(inside)?;
        if after.is_empty() {
            return Some(ip);
        }
        after.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some(ip);
    }
    let (host, port) = hop.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    let ip = host.parse::<Ipv4Addr>().ok()?;
    port.parse::<u16>().ok()?;
    Some(IpAddr::V4(ip))
}

/// Parse an RFC 7239 `Forwarded` header value
/// (`for=203.0.113.8;proto=https`, `for="[2001:db8::1]:443"`):
/// the first element whose `for=` pair names a parseable hop wins,
/// mirroring the first-valid-hop scan for `x-forwarded-for`.
/// Placeholder nodes (`for=unknown`, `for=_hidden`) and elements
/// without a `for=` pair are skipped; the hop itself goes through
/// [`parse_forwarded_hop`], so authority spellings work as there.
fn parse_forwarded_header(value: &str) -> Option<IpAddr> {
    value.split(',').find_map(|element| {
        element.split(';').find_map(|pair| {
            let (key, node) = pair.split_once('=')?;
            if !key.trim().eq_ignore_ascii_case("for") {
                return None;
            }
            let node = node.trim();
            let node = node
                .strip_prefix('"')
                .and_then(|rest| rest.strip_suffix('"'))
                .map_or(node, str::trim);
            parse_forwarded_hop(node)
        })
    })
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
            if segments[..3] == [0x64, 0xff9b, 1] && segments[4] >> 8 == 0 {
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

    /// Route a single HTTP request (`method`, `path`, headers, raw JSON `body`) with
    /// caller-supplied `peer_ip`, `now_ms`, and `elapsed_secs`.
    #[allow(clippy::too_many_arguments)]
    pub fn route<'a>(
        &mut self,
        method: &str,
        path: &str,
        peer_ip: IpAddr,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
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
        let user_ip = UserIp::from_headers(peer_ip, headers);
        // The rate limiter charges the header-resolved client IP,
        // but `handle_post`'s only use of its address argument is
        // the `fileSnapshot` localhost gate, which is a property of
        // the socket peer: passing `user_ip` there lets any remote
        // client pass the gate by naming `127.0.0.1` in a proxy
        // header (`cf-connecting-ip: 127.0.0.1`), and conversely
        // blocks a genuinely local peer whose proxy header names a
        // remote client. Hand the gate the peer as presented.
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
    fn first_valid_cf_connecting_ip_wins_over_a_later_duplicate() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let resolved = UserIp::from_headers(
            peer,
            [
                ("cf-connecting-ip", "203.0.113.7"),
                ("CF-Connecting-IP", "198.51.100.9"),
                ("x-forwarded-for", "198.51.100.10"),
            ],
        );
        assert_eq!(resolved.ip(), "203.0.113.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn x_real_ip_names_the_client_when_cf_and_xff_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // Header name is case-insensitive and the first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("X-Real-IP", "not-an-ip"), ("x-real-ip", "203.0.113.8")],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // cf-connecting-ip and x-forwarded-for still outrank it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("x-real-ip", "203.0.113.8"), ("x-forwarded-for", "198.51.100.9")],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(UserIp::from_headers(peer, [("x-real-ip", "unknown")]).ip(), peer);
    }

    #[test]
    fn fastly_client_ip_names_the_client_when_cf_xff_and_real_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // Header name is case-insensitive and the first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("Fastly-Client-IP", "not-an-ip"), ("fastly-client-ip", "203.0.113.8")],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // cf-connecting-ip, x-forwarded-for and x-real-ip still outrank it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("fastly-client-ip", "203.0.113.8"), ("x-real-ip", "198.51.100.9")],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("fastly-client-ip", "unknown")]).ip(),
            peer
        );
    }

    #[test]
    fn fly_client_ip_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // Header name is case-insensitive and the first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("Fly-Client-IP", "not-an-ip"), ("fly-client-ip", "203.0.113.8")],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // fastly-client-ip still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("fly-client-ip", "203.0.113.8"),
                    ("fastly-client-ip", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("fly-client-ip", "unknown")]).ip(),
            peer
        );
    }

    #[test]
    fn cloudfront_viewer_address_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // IPv4 viewer with source port; first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("CloudFront-Viewer-Address", "not-an-ip:46532"),
                    ("cloudfront-viewer-address", "203.0.113.8:46532"),
                ],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // Bare IPv6 viewer: the last segment is the source port, even
        // when the whole value would parse as a different IPv6 literal.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("cloudfront-viewer-address", "2001:db8::8:1234")],
            )
            .ip(),
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        // fly-client-ip still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("cloudfront-viewer-address", "203.0.113.8:46532"),
                    ("fly-client-ip", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("cloudfront-viewer-address", "unknown")]).ip(),
            peer
        );
    }

    #[test]
    fn netlify_client_connection_ip_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // Single client IP; first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("X-Nf-Client-Connection-Ip", "not-an-ip"),
                    ("x-nf-client-connection-ip", "203.0.113.8"),
                ],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // IPv6 client.
        assert_eq!(
            UserIp::from_headers(peer, [("x-nf-client-connection-ip", "2001:db8::8")]).ip(),
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        // cloudfront-viewer-address still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("x-nf-client-connection-ip", "203.0.113.8"),
                    ("cloudfront-viewer-address", "198.51.100.9:46532"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("x-nf-client-connection-ip", "unknown")]).ip(),
            peer
        );
    }

    #[test]
    fn azure_clientip_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // Single client IP; first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("X-Azure-ClientIP", "not-an-ip"),
                    ("x-azure-clientip", "203.0.113.8"),
                ],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // IPv6 client.
        assert_eq!(
            UserIp::from_headers(peer, [("x-azure-clientip", "2001:db8::8")]).ip(),
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        // cloudfront-viewer-address still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("x-azure-clientip", "203.0.113.8"),
                    ("cloudfront-viewer-address", "198.51.100.9:46532"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("x-azure-clientip", "unknown")]).ip(),
            peer
        );
    }

    #[test]
    fn appengine_user_ip_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // Single client IP; first valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("X-AppEngine-User-IP", "not-an-ip"),
                    ("x-appengine-user-ip", "203.0.113.8"),
                ],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // IPv6 client.
        assert_eq!(
            UserIp::from_headers(peer, [("x-appengine-user-ip", "2001:db8::8")]).ip(),
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        // x-azure-clientip still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("x-appengine-user-ip", "203.0.113.8"),
                    ("x-azure-clientip", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("x-appengine-user-ip", "unknown")]).ip(),
            peer
        );
    }


    #[test]
    fn ali_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // First valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("ali-cdn-real-ip", "not-an-ip"),
                    ("ali-cdn-real-ip", "203.0.113.8"),
                ],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // IPv6 client.
        assert_eq!(
            UserIp::from_headers(peer, [("ali-cdn-real-ip", "2001:db8::8")]).ip(),
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        // x-appengine-user-ip still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("ali-cdn-real-ip", "203.0.113.8"),
                    ("x-appengine-user-ip", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("ali-cdn-real-ip", "unknown")]).ip(),
            peer
        );
    }


    #[test]
    fn x_cluster_client_ip_names_the_client_when_earlier_headers_are_absent() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        // First valid value wins.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [("x-cluster-client-ip", "not-an-ip"), ("x-cluster-client-ip", "203.0.113.8")],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // IPv6 client.
        assert_eq!(
            UserIp::from_headers(peer, [("x-cluster-client-ip", "2001:db8::8")]).ip(),
            "2001:db8::8".parse::<IpAddr>().unwrap()
        );
        // ali-cdn-real-ip still outranks it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("x-cluster-client-ip", "203.0.113.8"),
                    ("ali-cdn-real-ip", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // No valid value still falls back to the socket peer.
        assert_eq!(
            UserIp::from_headers(peer, [("x-cluster-client-ip", "unknown")]).ip(),
            peer
        );
    }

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
    fn invalid_first_x_forwarded_for_hop_falls_through_to_the_next_hop() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for xff in [
            "unknown, 203.0.113.8, 198.51.100.9",
            ", 203.0.113.8",
            "not-an-ip, 203.0.113.8",
        ] {
            let resolved = UserIp::from_headers(peer, [("x-forwarded-for", xff)]);
            assert_eq!(
                resolved.ip(),
                "203.0.113.8".parse::<IpAddr>().unwrap(),
                "{xff}"
            );
        }
        // No valid hop at all still falls back to the socket peer, and
        // a valid first hop still wins over later hops.
        assert_eq!(
            UserIp::from_headers(peer, [("x-forwarded-for", "unknown, also-unknown")]).ip(),
            peer
        );
        assert_eq!(
            UserIp::from_headers(peer, [("x-forwarded-for", "203.0.113.8, 198.51.100.9")]).ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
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
    fn bracketed_or_ported_x_forwarded_for_hop_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (xff, expected) in [
            ("[2001:db8::1]:443, 198.51.100.9", "2001:db8::1"),
            ("[2001:db8::2], 198.51.100.9", "2001:db8::2"),
            ("203.0.113.8:1234, 198.51.100.9", "203.0.113.8"),
            // An invalid port is not a hop: the scan moves on.
            ("203.0.113.8:notaport, 198.51.100.9", "198.51.100.9"),
            ("[2001:db8::1]:99999, 198.51.100.9", "198.51.100.9"),
            ("unknown, 198.51.100.9", "198.51.100.9"),
        ] {
            assert_eq!(
                UserIp::from_headers(peer, [("x-forwarded-for", xff)]).ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{xff}"
            );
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
    fn invalid_first_cf_connecting_ip_still_falls_through() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let resolved = UserIp::from_headers(
            peer,
            [
                ("cf-connecting-ip", "not-an-ip"),
                ("x-forwarded-for", "203.0.113.8, 198.51.100.9"),
            ],
        );
        assert_eq!(resolved.ip(), "203.0.113.8".parse::<IpAddr>().unwrap());
        assert_eq!(UserIp::from_headers(peer, []).ip(), peer);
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
        // `meta` weighs 20, the whole budget: if the mistyped-`dex`
        // 422 were charged, the well-formed retry would be a 429.
        let rejected = router.route(
            "POST",
            INFO_HTTP_PATH,
            peer,
            [],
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
            [],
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
            [],
            br#"{"type":"meta"}"#,
            1_000,
            0.0,
        );
        assert_eq!(limited.status, HTTP_STATUS_TOO_MANY_REQUESTS);
    }

    #[test]
    fn a_proxy_header_cannot_name_the_localhost_peer() {
        use crate::handler::{InfoApiServer, InfoStateSnapshot};
        use global_constants::ChainName;

        let body: &[u8] = br#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"outPath":"snap.bin"}"#;
        let router = || {
            InfoHttpRouter::new(
                InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0)),
                InfoRequestRateLimiter::new(1_200, 60_000),
            )
        };
        // Remote socket peer naming 127.0.0.1 in a proxy header:
        // the localhost gate sees the peer, so the reply is the
        // non-localhost `null`, not the local dispatch (500 for the
        // unloaded state in this snapshot). The rate limiter still
        // charges the header-resolved client IP (weight 60).
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let mut router_remote = router();
        let reply = router_remote.route(
            "POST",
            INFO_HTTP_PATH,
            remote,
            [("cf-connecting-ip", "127.0.0.1")],
            body,
            1_000,
            0.0,
        );
        assert_eq!((reply.status, reply.body.as_str()), (HTTP_STATUS_OK, "null"));
        assert_eq!(
            router_remote
                .rate_limiter
                .used_weight("127.0.0.1".parse().unwrap(), 1_000),
            60
        );
        assert_eq!(router_remote.rate_limiter.used_weight(remote, 1_000), 0);
        // A genuinely local peer whose proxy header names a remote
        // client still passes the gate and reaches dispatch.
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let mut router_local = router();
        let reply = router_local.route(
            "POST",
            INFO_HTTP_PATH,
            local,
            [("cf-connecting-ip", "203.0.113.8")],
            body,
            1_000,
            0.0,
        );
        assert_eq!(reply.status, HTTP_STATUS_INTERNAL_ERROR);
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
    fn zone_id_cf_connecting_ip_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (cf, expected) in [
            ("fe80::1%eth0", "fe80::1"),
            ("fe80::2%25eth0", "fe80::2"),
            ("2001:db8::7%en0", "2001:db8::7"),
        ] {
            assert_eq!(
                UserIp::from_headers(
                    peer,
                    [("cf-connecting-ip", cf), ("x-forwarded-for", "198.51.100.9")],
                )
                .ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{cf}"
            );
        }
        // An empty or malformed zone, or a zone on an IPv4 literal,
        // is not a client: the x-forwarded-for hop still names it.
        for cf in ["fe80::1%", "fe80::1%bad zone", "203.0.113.8%eth0"] {
            assert_eq!(
                UserIp::from_headers(
                    peer,
                    [("cf-connecting-ip", cf), ("x-forwarded-for", "198.51.100.9")],
                )
                .ip(),
                "198.51.100.9".parse::<IpAddr>().unwrap(),
                "{cf}"
            );
        }
    }

    #[test]
    fn quoted_cf_connecting_ip_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (cf, expected) in [
            ("\"203.0.113.8\"", "203.0.113.8"),
            ("\"fe80::1%eth0\"", "fe80::1"),
            ("\"2001:db8::7\"", "2001:db8::7"),
        ] {
            assert_eq!(
                UserIp::from_headers(
                    peer,
                    [("cf-connecting-ip", cf), ("x-forwarded-for", "198.51.100.9")],
                )
                .ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{cf}"
            );
        }
        // A quoted placeholder or an unmatched quote is not a
        // client: the x-forwarded-for hop still names it.
        for cf in ["\"unknown\"", "\"203.0.113.8"] {
            assert_eq!(
                UserIp::from_headers(
                    peer,
                    [("cf-connecting-ip", cf), ("x-forwarded-for", "198.51.100.9")],
                )
                .ip(),
                "198.51.100.9".parse::<IpAddr>().unwrap(),
                "{cf}"
            );
        }
    }

    #[test]
    fn quoted_x_forwarded_for_hop_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (xff, expected) in [
            ("\"203.0.113.8\", 198.51.100.9", "203.0.113.8"),
            ("\"[2001:db8::1]:443\", 198.51.100.9", "2001:db8::1"),
            ("\"203.0.113.8:1234\", 198.51.100.9", "203.0.113.8"),
            // A quoted placeholder or an unmatched quote is not a
            // hop: the scan moves on.
            ("\"unknown\", 198.51.100.9", "198.51.100.9"),
            ("\"203.0.113.8, 198.51.100.9", "198.51.100.9"),
        ] {
            assert_eq!(
                UserIp::from_headers(peer, [("x-forwarded-for", xff)]).ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{xff}"
            );
        }
    }

    #[test]
    fn zone_id_x_forwarded_for_hop_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (xff, expected) in [
            ("fe80::1%eth0, 198.51.100.9", "fe80::1"),
            ("fe80::2%25eth0, 198.51.100.9", "fe80::2"),
            ("[fe80::3%eth0]:443, 198.51.100.9", "fe80::3"),
            ("[fe80::4%25en0], 198.51.100.9", "fe80::4"),
            // An empty or malformed zone is not a hop: the scan
            // moves on, as does a zone on an IPv4 literal.
            ("fe80::1%, 198.51.100.9", "198.51.100.9"),
            ("fe80::1%bad zone, 198.51.100.9", "198.51.100.9"),
            ("203.0.113.8%eth0, 198.51.100.9", "198.51.100.9"),
            ("unknown, 198.51.100.9", "198.51.100.9"),
        ] {
            assert_eq!(
                UserIp::from_headers(peer, [("x-forwarded-for", xff)]).ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{xff}"
            );
        }
    }

    #[test]
    fn bracketed_or_ported_cf_connecting_ip_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (cf, expected) in [
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("[2001:db8::2]", "2001:db8::2"),
            ("203.0.113.8:1234", "203.0.113.8"),
            ("203.0.113.8", "203.0.113.8"),
        ] {
            let resolved = UserIp::from_headers(
                peer,
                [("cf-connecting-ip", cf), ("x-forwarded-for", "198.51.100.9")],
            );
            assert_eq!(
                resolved.ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{cf}"
            );
        }
        // An invalid port is still not a client: the forwarded-for
        // hop names it, exactly as an unparseable value did before.
        let resolved = UserIp::from_headers(
            peer,
            [
                ("cf-connecting-ip", "203.0.113.8:notaport"),
                ("x-forwarded-for", "198.51.100.9"),
            ],
        );
        assert_eq!(resolved.ip(), "198.51.100.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn forwarded_header_names_the_client() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for (forwarded, expected) in [
            ("for=203.0.113.8;proto=https", "203.0.113.8"),
            ("for=\"[2001:db8::1]:443\";proto=https", "2001:db8::1"),
            ("for=unknown, for=203.0.113.9", "203.0.113.9"),
            ("by=198.51.100.1;for=203.0.113.10", "203.0.113.10"),
        ] {
            assert_eq!(
                UserIp::from_headers(peer, [("forwarded", forwarded)]).ip(),
                expected.parse::<IpAddr>().unwrap(),
                "{forwarded}"
            );
        }
        // Placeholders alone name nobody: the peer still wins, and
        // a valid x-forwarded-for still beats Forwarded.
        assert_eq!(
            UserIp::from_headers(peer, [("forwarded", "for=unknown;proto=https")]).ip(),
            peer
        );
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("forwarded", "for=203.0.113.8"),
                    ("x-forwarded-for", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        // Forwarded ranks directly after x-forwarded-for: it beats
        // the single-IP vendor headers, and a cf-connecting-ip
        // value still beats it.
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("x-real-ip", "198.51.100.9"),
                    ("forwarded", "for=203.0.113.8"),
                ],
            )
            .ip(),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            UserIp::from_headers(
                peer,
                [
                    ("forwarded", "for=203.0.113.8"),
                    ("cf-connecting-ip", "198.51.100.9"),
                ],
            )
            .ip(),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
    }
}
