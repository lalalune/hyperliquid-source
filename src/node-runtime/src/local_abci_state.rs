//! Startup local ABCI state admission and hardfork-upgrade decision logic
//! matching node #115 `node/src/local_abci_state.rs` (`0x2adce40..0x2ae00f8`).

use crate::NodeError;
use crate::gossip_config::RootNodeIp;
use net_utils::{GossipStatus, Hardfork};
use node115_base::limited_display::LimitedDisplay;
use std::{collections::BTreeMap, fmt, net::Ipv4Addr, time::Duration};

/// Default minimum. 0x2adf6fc also permits one valid reply when the
/// original address list has exactly one element.
pub const MIN_VALID_RPC_STATUSES: usize = 2;

/// The outer gossip RPC request timer at 0x2ae0199.
pub const STATUS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);

/// 0x2adcf7c -> 0x2adfc8b -> 0x2adeb5d, after a failed round.
pub const STATUS_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Maximum height lag before local ABCI state is declared stale
/// (`0x2add488..0x2add4ad`: `local_height.saturating_add(0x4e20) <= remote.latest_height`).
pub const MAX_LOCAL_HEIGHT_LAG: u64 = 20_000;

/// Maximum consensus-round distance past the selected remote hardfork round for triggering
/// network upgrade initialization (`0x2add52c..0x2add54e`: `remote.hardfork.round.saturating_add(0x190)`).
pub const UPGRADE_ROUND_WINDOW: u64 = 400;

/// Observed diagnostic messages in `0x2adce40..0x2ae00f8`.
pub const INSUFFICIENT_RPC_STATUSES_MSG: &str = "unable to find at least 2 valid rpc statuses";
pub const LOCAL_HEIGHT_TOO_FAR_BEHIND_MSG: &str = "local height is too far behind";
pub const LOCAL_HEIGHT_STALE_HARDFORK_MSG: &str = "local height is from stale hardfork";
pub const INITIALIZING_FOR_UPGRADE_MSG: &str = "initializing for network upgrade";
pub const APPLYING_HARDFORK_MSG: &str = "applying hardfork to frozen local abci_state";
pub const INITIALIZING_WITH_LOCAL_STATE_MSG: &str = "initializing with local abci_state";

/// The root arm's warning, printed through `std::io::_print` (slot 0x64e0ae8)
/// at 0x2ade127 with template 0x43099f,
/// `"{} WARN >>> {} @@ {} @@ [root_node_ips: {}]\n\n"`. The time and the
/// program label are formatted by 0x2e41fb0 and 0x24a7c50. The message is a
/// literal `fmt::Arguments` and the list is the Debug text of the copied
/// roots, each in the 10,000-byte `LimitedDisplay` (0x2600610, 0x2600010).
pub fn root_node_ips_warning(
    time: impl fmt::Display,
    program: &str,
    root_node_ips: &[RootNodeIp],
) -> String {
    format!(
        "{time} WARN >>> {program} @@ {} @@ [root_node_ips: {:?}]\n\n",
        LimitedDisplay(format_args!("using root node ips")),
        LimitedDisplay(root_node_ips),
    )
}

/// The warning of the validator arm (0x2ade449) and of the local restore
/// 0x2cc1120 (0x2cc3064), with template 0x43460d, `"{} WARN >>> {} @@ {}\n\n"`.
pub fn validator_node_ips_warning(time: impl fmt::Display, program: &str) -> String {
    format!(
        "{time} WARN >>> {program} @@ {}\n\n",
        LimitedDisplay(format_args!("using validator node ips")),
    )
}

/// The checkpoint fields read or changed by the startup hardfork guard.
/// Ancillary exchange resets and the checkpoint reader are outside this projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAbciCheckpoint {
    pub height: u64,
    pub round: u64,
    pub hardfork_height: u64,
    pub hardfork: Hardfork,
    pub scheduled_freeze_height: Option<u64>,
}

impl LocalAbciCheckpoint {
    /// Prepare once per restore. The caller supplies elapsed time since Context.time
    /// (zero for future timestamps) and the two possible sources of peers.
    /// Reuse the returned plan for every retry.
    pub fn prepare(
        &mut self,
        age: Duration,
        roots: Option<&[Ipv4Addr]>,
        validators: impl FnOnce() -> Vec<Ipv4Addr>,
    ) -> LocalStatusPlan {
        let mut max_age = Duration::from_secs(540);
        if let Some(freeze_height) = self.scheduled_freeze_height {
            assert!(
                freeze_height >= self.height,
                "assertion failed: freeze_height >= self.locus.context.height()"
            );
            if freeze_height == self.height {
                // 0x2addb77..0x2addba4 precedes *both* peer sources.
                self.hardfork_height = self.height;
                self.hardfork.version = self.hardfork.version.saturating_add(1);
                self.hardfork.round = self.round;
                self.scheduled_freeze_height = None;
                max_age = Duration::from_secs(840);
            }
        }
        let peers = match roots {
            Some(_) if age <= max_age => return LocalStatusPlan::UseLocal,
            Some(ips) => ips.to_vec(),
            None => validators(),
        };
        LocalStatusPlan::Query {
            local: LocalAbciSnapshot {
                height: self.height,
                hardfork: self.hardfork,
                use_validator_ips: roots.is_none(),
            },
            peers,
        }
    }
}

/// The selected address vector is captured before the first attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalStatusPlan {
    UseLocal,
    Query {
        local: LocalAbciSnapshot,
        peers: Vec<Ipv4Addr>,
    },
}

impl LocalStatusPlan {
    /// Drive the retry loop with a caller-supplied interruptible wait.
    pub fn resolve(
        &self,
        mut query: impl FnMut(Ipv4Addr, Duration) -> Result<Option<GossipStatus>, NodeError>,
        mut wait: impl FnMut(Duration) -> Result<(), NodeError>,
    ) -> Result<LocalStateDecision, NodeError> {
        let Self::Query { local, peers } = self else {
            return Ok(LocalStateDecision::UseLocal);
        };
        loop {
            let decision = query_local_abci_state_once(*local, peers, &mut query);
            if decision != LocalStateDecision::InsufficientRpcStatuses {
                return Ok(decision);
            }
            wait(STATUS_RETRY_DELAY)?;
        }
    }
}

/// Local ABCI state and peer source at the status comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAbciSnapshot {
    pub height: u64,
    pub hardfork: Hardfork,
    /// Set when no root configuration was supplied (0x2addc67..0x2addc76).
    pub use_validator_ips: bool,
}

/// Startup decision produced by `node/src/local_abci_state.rs` (`0x2add47d..0x2add6a8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalStateDecision {
    /// Too few distinct valid peer statuses for this round.
    InsufficientRpcStatuses,
    /// `local.height.saturating_add(20_000) <= remote.latest_height` (`0x2add488..0x2add4ad`).
    StaleTooFarBehind,
    /// `local.height < remote.hardfork_height` or `local.hardfork < remote.hardfork` (`0x2add4bf..0x2add4ef`).
    StaleHardfork,
    /// Using validator addresses and within `UPGRADE_ROUND_WINDOW` (400) rounds (`0x2add516..0x2add554`).
    InitializeForUpgrade,
    /// Local state is fresh and matches current hardfork (`"initializing with local abci_state"`).
    UseLocal,
}

impl LocalStateDecision {
    pub const fn diagnostic_msg(self) -> &'static str {
        match self {
            Self::InsufficientRpcStatuses => INSUFFICIENT_RPC_STATUSES_MSG,
            Self::StaleTooFarBehind => LOCAL_HEIGHT_TOO_FAR_BEHIND_MSG,
            Self::StaleHardfork => LOCAL_HEIGHT_STALE_HARDFORK_MSG,
            Self::InitializeForUpgrade => INITIALIZING_FOR_UPGRADE_MSG,
            Self::UseLocal => INITIALIZING_WITH_LOCAL_STATE_MSG,
        }
    }
}

/// Run one round over the selected root or validator IPs, in supplied
/// order. The transport callback owns the per-request timeout. A missing
/// reply or an RPC error skips this occurrence only. Retry an insufficient
/// round after STATUS_RETRY_DELAY, starting with a fresh status map.
pub fn query_local_abci_state_once(
    local: LocalAbciSnapshot,
    peers: &[Ipv4Addr],
    mut query: impl FnMut(Ipv4Addr, Duration) -> Result<Option<GossipStatus>, NodeError>,
) -> LocalStateDecision {
    let mut replies = BTreeMap::new();
    for &ip in peers {
        if let Ok(Some(status)) = query(ip, STATUS_QUERY_TIMEOUT) {
            // 0x2dbe264 replaces all six words on a repeated IP.
            replies.insert(ip, status);
        }
    }
    if replies.len() < MIN_VALID_RPC_STATUSES && peers.len() != 1 {
        return LocalStateDecision::InsufficientRpcStatuses;
    }
    evaluate_replies(local, replies.into_values())
}

/// Evaluate prevalidated, distinct statuses without a configured peer
/// list. Use query_local_abci_state_once for the single-address exception.
pub fn evaluate_local_abci_state(
    local: LocalAbciSnapshot,
    remote_statuses: &[GossipStatus],
) -> LocalStateDecision {
    if remote_statuses.len() < MIN_VALID_RPC_STATUSES {
        return LocalStateDecision::InsufficientRpcStatuses;
    }
    evaluate_replies(local, remote_statuses.iter().copied())
}

fn evaluate_replies(
    local: LocalAbciSnapshot,
    statuses: impl Iterator<Item = GossipStatus>,
) -> LocalStateDecision {
    // 0x2adf92a..0x2adf99b compares heights separately, the hardfork
    // lexicographically and the optional consensus round with None first.
    let Some(remote) = statuses.reduce(|a, b| GossipStatus {
        hardfork_height: a.hardfork_height.max(b.hardfork_height),
        latest_height: a.latest_height.max(b.latest_height),
        hardfork: a.hardfork.max(b.hardfork),
        latest_consensus_round: a.latest_consensus_round.max(b.latest_consensus_round),
    }) else {
        return LocalStateDecision::InsufficientRpcStatuses;
    };

    // 1. 0x2add488..0x2add4ad: local_height.saturating_add(20_000) <= remote.latest_height
    if local.height.saturating_add(MAX_LOCAL_HEIGHT_LAG) <= remote.latest_height {
        return LocalStateDecision::StaleTooFarBehind;
    }

    // 2. 0x2add4bf..0x2add4ef: local_height < remote.hardfork_height || local_hardfork < remote.hardfork
    if local.height < remote.hardfork_height || local.hardfork < remote.hardfork {
        return LocalStateDecision::StaleHardfork;
    }

    // RDI at 0x2add52c comes from stack +8, restored from the winning
    // remote hardfork at 0x2adfd4c. R12 holds the local round.
    if local.use_validator_ips {
        let within_window = match remote.latest_consensus_round {
            None => true,
            Some(remote_round) => {
                remote.hardfork.round.saturating_add(UPGRADE_ROUND_WINDOW) > remote_round
            }
        };
        if within_window {
            return LocalStateDecision::InitializeForUpgrade;
        }
    }

    LocalStateDecision::UseLocal
}
