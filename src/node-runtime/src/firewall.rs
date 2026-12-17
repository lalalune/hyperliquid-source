//! Firewall IP set diffing, reachability check, and visor time-lock paths matching
//! node #115 `node/src/firewall_ips.rs` (`0x4d56d10`) and `node/src/visor_time_lock.rs`
//! (`0x5a69e60`, `0x5a35f50`).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Observed reachability check failure message at `.rodata 0x605d88`.
pub const UNREACHABLE_PEERS_MSG: &str = "Unreachable peers were found. Do not run validator with current IP until all peers have added it to their firewalls.";

/// Local visor time-lock directories at `.rodata 0x93ad97..0x93adbf`.
pub const VISOR_TIME_LOCK_DIR: &str = "visor_time_lock";
pub const PUBLISHER_VISOR_TIME_LOCK_DIR: &str = "publisher_visor_time_lock";

/// Remote staging directories selected at #115 0x5a35fb6 (31 or 51 bytes).
pub const VISOR_STAGING_NOT_READY: &str = "visor_staging_NOT_READY_FOR_USE";
const PUBLISHER_VISOR_STAGING: &str = "validator-publisher/visor_staging_NOT_READY_FOR_USE";

/// Asymmetric difference between ABCI validator IPs and active firewall allowlist,
/// matching `.rodata 0x439ec6` (`abci_minus_firewall`, `firewall_minus_abci`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallDiff {
    pub abci_minus_firewall: BTreeSet<Ipv4Addr>,
    pub firewall_minus_abci: BTreeSet<Ipv4Addr>,
}

/// Firewall allowlist manager.
#[derive(Clone, Debug, Default)]
pub struct FirewallIps {
    allowed: BTreeSet<Ipv4Addr>,
}

impl FirewallIps {
    pub fn new(initial: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        Self {
            allowed: initial.into_iter().collect(),
        }
    }

    pub fn is_allowed(&self, ip: Ipv4Addr) -> bool {
        self.allowed.contains(&ip)
    }

    pub fn diff_against_abci(&self, abci_ips: &BTreeSet<Ipv4Addr>) -> FirewallDiff {
        FirewallDiff {
            abci_minus_firewall: abci_ips.difference(&self.allowed).copied().collect(),
            firewall_minus_abci: self.allowed.difference(abci_ips).copied().collect(),
        }
    }

    pub fn sync_to_abci(&mut self, abci_ips: &BTreeSet<Ipv4Addr>) -> FirewallDiff {
        let diff = self.diff_against_abci(abci_ips);
        self.allowed = abci_ips.clone();
        diff
    }

    pub fn allowed(&self) -> &BTreeSet<Ipv4Addr> {
        &self.allowed
    }
}

/// Format reachability validation result matching `.rodata 0x605d88`.
pub fn check_peer_reachability(unreachable: &[Ipv4Addr]) -> Result<(), String> {
    if unreachable.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{UNREACHABLE_PEERS_MSG} unreachable addresses: {unreachable:?}"
        ))
    }
}

/// Logical fields of the 0x18-byte allocation passed at #115 0x5a6a45d.
/// Offsets are +0, +8, +16 and +17. This is not a native ABI type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeLockInput {
    pub last: u64,
    pub active: u64,
    pub chain: crate::Chain,
    pub publisher: bool,
}

impl TimeLockInput {
    /// Chain and relative path for the alerter's remote active-index lookup.
    /// At #115 0x5a35fe1 the selected slice reaches 0x15880c0, which appends
    /// `/active` before resolving the source. No I/O or index comparison here.
    pub fn staging_active_request(&self) -> (crate::Chain, String) {
        let directory = if self.publisher {
            PUBLISHER_VISOR_STAGING
        } else {
            VISOR_STAGING_NOT_READY
        };
        (self.chain, format!("{directory}/active"))
    }

    /// Candidates are converted name slices in provider order. Read failures
    /// enter as an empty iterator or absent active bytes. Diagnostics omitted.
    pub fn from_candidates<B: AsRef<[u8]>>(
        chain: crate::Chain,
        publisher: bool,
        names: impl IntoIterator<Item = impl AsRef<[u8]>>,
        active: impl FnOnce() -> Option<B>,
    ) -> Self {
        // Both decimal loops accept an optional plus, with no whitespace.
        fn index(bytes: &[u8]) -> Option<u64> {
            std::str::from_utf8(bytes).ok()?.parse().ok()
        }

        // 0x5a69fef takes the final accepted slot, even if it is zero.
        let last = names
            .into_iter()
            .filter_map(|name| index(name.as_ref().strip_suffix(b".json")?))
            .last()
            .unwrap_or_default();
        Self {
            last,
            active: active().and_then(|b| index(b.as_ref())).unwrap_or_default(),
            chain,
            publisher,
        }
    }
}
