//! HTTP endpoint, `handle_request_rate_limiter` timing label, request weights,
//! `user_ip` extractor, `/info` HTTP router, timing, localhost access,
//! future-resume state, and snapshot-guard invariants observed in node #115 `info_server`:
//! - `/info` & `Web /info` (`0x605aec`, `0x2aedea1`)
//! - `0x2e3ed10..0x2e414d3` (`router.rs`, `handler.rs`, `handle_request.rs`, `user_ip.rs`)
//! - 55-entry per-request weight table verified in `RE-015-node115-info-api-identity-batch-10`
//! - `0x2979780` (Info API future resume state byte `+0x18`)
//! - `0x29698d0` (conditional second-query tag dispatch)
//! - `0x2a52620` & `0x2a3ceb0` (per-query `S+0x6a8` snapshot reader-count guard)

use std::net::IpAddr;

use crate::handler::{InfoApiServer, InfoHttpResponse};
use crate::request::InfoRequestKind;

/// HTTP POST route path observed at `.rodata` `0x605aec`.
pub const INFO_HTTP_PATH: &str = "/info";

/// Service banner label observed at `.rodata` `0x605af1`.
pub const WEB_INFO_SERVICE_LABEL: &str = "Web /info";

/// Label of the request timer (`.rodata` `0x644408`, passed in `0x2e3fd4b`). Despite the
/// name it only records how long a request took (RE-008-request-rate-limiter-observer-115).
pub const HANDLE_REQUEST_RATE_LIMITER: &str = "handle_request_rate_limiter";

/// HTTP status codes materialized by the `/info` router and handler.
pub const HTTP_STATUS_OK: u16 = 200;
pub const HTTP_STATUS_NOT_FOUND: u16 = 404;
pub const HTTP_STATUS_METHOD_NOT_ALLOWED: u16 = 405;
pub const HTTP_STATUS_INTERNAL_ERROR: u16 = 500;

/// Exact 55-entry base request weight table indexed by `InfoRequestKind::discriminant()`
/// (`0..=54`), authenticated directly from node #115 `.rodata`
/// (`RE-015-node115-info-api-identity-batch-9` / `batch-10`).
///
/// The handler stores the weight at `0x2e3fc38`, copies it once at `0x2e408e1` and never reads
/// the copy: no request is refused for its weight, whoever sends it and however often. See
/// `RE-015-i3921-info-weight-unread-115`.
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

/// Offline pure-std `/info` HTTP router wiring `user_ip`, localhost gating (`fileSnapshot`),
/// and all 55 `InfoRequestKind` variants via [`InfoApiServer`].
#[derive(Clone, Debug)]
pub struct InfoHttpRouter {
    pub server: InfoApiServer,
}

impl InfoHttpRouter {
    #[must_use]
    pub fn new(server: InfoApiServer) -> Self {
        Self { server }
    }

    /// Route a single HTTP request (`method`, `path`, raw JSON `body`) with
    /// caller-supplied socket `peer_ip` and `elapsed_secs`.
    pub fn route(
        &mut self,
        method: &str,
        path: &str,
        peer_ip: IpAddr,
        body: &[u8],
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
    use crate::handler::InfoStateSnapshot;
    use global_constants::ChainName;

    fn router() -> InfoHttpRouter {
        InfoHttpRouter::new(InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 0, 0)))
    }

    #[test]
    fn the_localhost_gate_sees_the_socket_peer() {
        let body: &[u8] = br#"{"type":"fileSnapshot","request":{"type":"referrerStates"},"includeHeightInOutput":false,"outPath":"snap.bin"}"#;
        // A remote socket peer gets the non-localhost `null`.
        let remote: IpAddr = "192.0.2.1".parse().unwrap();
        let reply = router().route("POST", INFO_HTTP_PATH, remote, body, 0.0);
        assert_eq!((reply.status, reply.body.as_str()), (HTTP_STATUS_OK, "null"));
        // A local socket peer passes the gate and reaches dispatch
        // (500 for the unloaded state in this snapshot).
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let reply = router().route("POST", INFO_HTTP_PATH, local, body, 0.0);
        assert_eq!(reply.status, HTTP_STATUS_INTERNAL_ERROR);
        assert_eq!(UserIp::from_peer(local), UserIp(local));
    }

    /// #115 stores the weight of a request and never reads it back
    /// (RE-015-i3921-info-weight-unread-115), so one peer can repeat the
    /// heaviest requests without a refusal.
    #[test]
    fn no_request_is_refused_for_its_weight() {
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let mut router = router();
        for body in [&br#"{"type":"perpDexs"}"#[..], br#"{"type":"meta"}"#, br#"{"type":"exchangeStatus"}"#] {
            let first = router.route("POST", INFO_HTTP_PATH, peer, body, 0.0);
            assert_eq!(first.status, HTTP_STATUS_OK);
            for _ in 0..200 {
                assert_eq!(router.route("POST", INFO_HTTP_PATH, peer, body, 0.0), first);
            }
        }
    }
}
