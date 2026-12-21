//! Firewall IP set diffing, reachability check, alert evaluation, and visor time-lock paths
//! matching node #115 `node/src/firewall_ips.rs` (`0x4d56a00`, `0x4d56d10`) and
//! `node/src/visor_time_lock.rs` (`0x5a69e60`, `0x5a35f50`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use global_constants::AwsName;

/// Observed reachability check failure message at `.rodata 0x605d88`.
pub const UNREACHABLE_PEERS_MSG: &str = "Unreachable peers were found. Do not run validator with current IP until all peers have added it to their firewalls.";

/// Observed firewall mismatch alert message at `.rodata 0x916032` (34 bytes, encoded `0x45` at
/// `0x4d570e3` as `(34 << 1) | 1` in Rust 1.95 `fmt::Arguments`).
pub const FIREWALL_MISMATCH_ALERT_MSG: &str = "firewall does not match validators";

/// `AwsName` bitmask checked at `#115 0x4d56d3b..0x4d56d48` (`cmp $0x12; bt $0x50006`):
/// skips mismatch alert evaluation on `DummyTokyo` (1), `DummyTokyo2` (2), `Eb` (16), and `Ee` (18).
pub const FIREWALL_ALERT_SKIP_AWS_MASK: u64 = 0x5_0006;

/// Maximum `AwsName` discriminant covered by [`FIREWALL_ALERT_SKIP_AWS_MASK`] (`0x4d56d3b`).
pub const FIREWALL_ALERT_SKIP_AWS_MAX: u8 = 0x12;

/// Extra firewall-only IP count tolerated without alerting (`0x4d5708c`: `cmpq $0x6; jbe`).
/// Alert triggers when `firewall_minus_abci.len() > 6` (i.e. `>= 7`) or `!abci_minus_firewall.is_empty()`.
pub const FIREWALL_EXTRA_ALERT_THRESHOLD: usize = 6;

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

/// Firewall allowlist entry layout matching `RE-001-foundation-firewall-entry` (`0x1eb4400`)
/// and `#115` `0x4d56a00` / `0x5b91e90` (`allowed` byte at value offset `+0x18`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallEntry {
    pub allowed: bool,
    pub name: String,
}

/// Result of `#115` `0x4d56d10` (`node/src/firewall_ips.rs:63:13`) mismatch evaluation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallAlertEvaluation {
    pub skipped_by_aws_name: bool,
    pub abci_minus_firewall: BTreeSet<Ipv4Addr>,
    pub firewall_minus_abci: BTreeSet<Ipv4Addr>,
    pub threshold_exceeded: bool,
    pub alert_emitted: bool,
}

/// Host skip gate at `#115 0x4d56d36..0x4d56d48` (`STATIC_CONFIG.aws_name`).
#[inline]
pub const fn skips_firewall_mismatch_alert(aws_name: AwsName) -> bool {
    aws_name.matches_bitmask(FIREWALL_ALERT_SKIP_AWS_MAX, FIREWALL_ALERT_SKIP_AWS_MASK)
}

/// RFC1918 private IPv4 check inlined at `#115 0x4d56a12..0x4d56a3e`:
/// `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
#[inline]
pub const fn is_rfc1918_private(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (b & 0xf0) == 16) || (a == 192 && b == 168)
}

/// Lookup predicate at `#115 0x4d56a00..0x4d56d0d`: checks `ip` directly in `entries`,
/// falling back to the first matching `private_to_public` NAT mapping when `ip` is
/// RFC1918 private (`0x4d56a40..0x4d56a87`), and returns `Some(!entry.allowed)`
/// (`0 = Some(false)` allowed, `1 = Some(true)` blocked, `2 = None` absent).
pub fn lookup_ip_disallowed(
    entries: &BTreeMap<Ipv4Addr, FirewallEntry>,
    private_to_public: &[(Ipv4Addr, Ipv4Addr)],
    ip: Ipv4Addr,
) -> Option<bool> {
    if let Some(entry) = entries.get(&ip) {
        return Some(!entry.allowed);
    }
    if is_rfc1918_private(ip) {
        let mapped = private_to_public
            .iter()
            .find_map(|&(priv_ip, pub_ip)| (priv_ip == ip).then_some(pub_ip))?;
        return entries.get(&mapped).map(|entry| !entry.allowed);
    }
    None
}

/// Evaluate firewall-vs-ABCI mismatch alert semantics matching `#115 0x4d56d10..0x4d571fe`
/// (`node/src/firewall_ips.rs:63:13`) and its `BTreeSet::retain` helper `0x51eab50` -> `0x4d56a00`.
pub fn evaluate_firewall_mismatch_alert(
    aws_name: AwsName,
    entries: &BTreeMap<Ipv4Addr, FirewallEntry>,
    private_to_public: &[(Ipv4Addr, Ipv4Addr)],
    abci_ips: &BTreeSet<Ipv4Addr>,
    guard_allows: impl FnOnce() -> bool,
) -> FirewallAlertEvaluation {
    if skips_firewall_mismatch_alert(aws_name) {
        return FirewallAlertEvaluation {
            skipped_by_aws_name: true,
            ..FirewallAlertEvaluation::default()
        };
    }

    // 0x5349480 -> 0x5b91e90 collects keys with `entry.allowed == true`.
    let firewall_allowed: BTreeSet<Ipv4Addr> = entries
        .iter()
        .filter_map(|(&ip, entry)| entry.allowed.then_some(ip))
        .collect();

    // 0x4d56fb5..0x4d57053: `abci_ips \ firewall_allowed`, then `0x51eab50` removes every IP
    // where `0x4d56a00(self, ip)` returns non-zero (`Some(true)` or `None`), retaining only
    // `Some(false)` (`0x51eabd2: test al, al; jne remove`).
    let mut abci_minus_firewall: BTreeSet<Ipv4Addr> =
        abci_ips.difference(&firewall_allowed).copied().collect();
    abci_minus_firewall
        .retain(|ip| lookup_ip_disallowed(entries, private_to_public, *ip) == Some(false));

    // 0x4d57055..0x4d57084: `firewall_allowed \ abci_ips`.
    let firewall_minus_abci: BTreeSet<Ipv4Addr> =
        firewall_allowed.difference(abci_ips).copied().collect();

    // 0x4d57084..0x4d570b6: alert if `!abci_minus_firewall.is_empty()` or
    // `firewall_minus_abci.len() > 6`, gated by `BucketGuard::guard` (`0x154ce40`).
    let threshold_exceeded = !abci_minus_firewall.is_empty()
        || firewall_minus_abci.len() > FIREWALL_EXTRA_ALERT_THRESHOLD;
    let alert_emitted = threshold_exceeded && guard_allows();

    FirewallAlertEvaluation {
        skipped_by_aws_name: false,
        abci_minus_firewall,
        firewall_minus_abci,
        threshold_exceeded,
        alert_emitted,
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
