//! Pure-Rust reconstruction of node #115 `AgentTracker` expiry sweep and approval paths.
//!
//! Anchored to Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), with unified
//! offline `tools/x86_115.py` emulation evidence in
//! `research/work-items/RE-010-i3914-agent-tracker-emulation-115/`:
//!
//! - `0x3be8660..0x3be8984` (`804 B`): `AgentTracker` pending-removal expiry sweep
//!   (`expire_pending`), reached via RELATIVE slot `0x64e7900`.
//! - `0x3be8990..0x3be8dc1` (`1,073 B`): `AgentTracker` primary-agent approval
//!   (`approve_primary`), reached via RELATIVE slot `0x64e7ed0`.
//! - `0x3be7200..0x3be7996` (`1,942 B`): `AgentTracker` named extra-agent approval
//!   (`approve_named`), reached via RELATIVE slot `0x64e7ee0`.
//!
//! Operates directly on [`MainAgent`], [`ExtraAgent`], and [`AgentTimestamp`] from
//! [`crate::agent_wire`] and preserves `#115`'s exact `IndexMap` entry ordering across all
//! five internal maps (`+0x00` primary, `+0x48` named, `+0x90` `agent_to_user`, `+0xd8`
//! `nonces`, `+0x120` `pending`), including swap-remove vs. shift-remove semantics.

use core::cmp::Ordering;
use std::collections::{BTreeSet, VecDeque};

use crate::agent_wire::{AgentTimestamp, ExtraAgent, MainAgent};
use crate::daycount_date::node115_date_from_ce_days;
use crate::Address;

/// Success status word returned by `0x3be8990` and `0x3be7200` (`0x01a2`).
pub const STATUS_OK: u16 = 0x01a2;

/// Primary approval rejection (`0x3be8a31`): proposed agent address is already bound in
/// `agent_to_user` to a different user or to a non-primary slot of the same owner.
pub const STATUS_PRIMARY_AGENT_ALREADY_USED: u16 = 0x0054;

/// Named approval rejection (`0x3be7222`): agent name byte length is outside `1..=16`.
pub const STATUS_INVALID_AGENT_NAME_LEN: u16 = 0x0056;

/// Named approval rejection (`0x3be7268`): proposed agent address is already present in
/// `agent_to_user`.
pub const STATUS_NAMED_AGENT_ALREADY_USED: u16 = 0x0059;

/// Named approval rejection (`0x3be78c2`): owner already has at least
/// `bonus.saturating_mul(2).saturating_add(3)` extra agents and is not in
/// [`UNLIMITED_EXTRA_AGENT_OWNERS`].
pub const STATUS_TOO_MANY_EXTRA_AGENTS: u16 = 0x005a;

/// Minimum UTF-8 byte length accepted by `0x3be7200` (`0x3be7214..0x3be7220`).
pub const MIN_EXTRA_AGENT_NAME_LEN: usize = 1;

/// Maximum UTF-8 byte length accepted by `0x3be7200` (`0x3be7214..0x3be7220`).
pub const MAX_EXTRA_AGENT_NAME_LEN: usize = 16;

/// Pending removal grace delay in seconds (`f64` literal `6.0` at `.rodata` `0x458e08`).
pub const REMOVAL_DELAY_SECONDS: u32 = 6;

/// Packed `#115` maximum `NaiveDateTime` constant at `.rodata` `0x4679d0`
/// (`+262142-12-31T23:59:59.999999999`), used when `now + 6.0s` overflows `NaiveDate`.
pub const MAX_TIMESTAMP_RAW: (u32, u32, u32) = (0x7fff_d6de, 86_399, 999_999_999);

/// Proleptic Gregorian CE day number of `+262142-12-31` (`MAX_YEAR = 262_142`).
const MAX_CE_DAY: i32 = 95_745_399;

/// Three owner addresses exempted from the extra-agent count cap in `0x3be7200`
/// (`.rodata` `0x7c936d`, `0x7c9381`, `0x7c9395`).
pub const UNLIMITED_EXTRA_AGENT_OWNERS: [Address; 3] = [
    [
        0x67, 0x7d, 0x83, 0x1a, 0xef, 0x53, 0x28, 0x19, 0x08, 0x52, 0xe2, 0x4f, 0x13, 0xc4, 0x6c,
        0xac, 0x05, 0xf9, 0x84, 0xe7,
    ],
    [
        0x3c, 0x83, 0xa5, 0xca, 0xe3, 0x2a, 0x05, 0xe8, 0x8c, 0xa6, 0xa0, 0x35, 0x0e, 0xdb, 0x54,
        0x01, 0x94, 0x85, 0x1a, 0x76,
    ],
    [
        0x4d, 0xbf, 0x39, 0x4d, 0xa4, 0xb3, 0x48, 0xb8, 0x8e, 0x80, 0x90, 0xd2, 0x20, 0x51, 0xaf,
        0x83, 0xe4, 0xcb, 0xae, 0xf4,
    ],
];

/// Returns `#115`'s maximum `NaiveDateTime` fallback (`0x4679d0`).
pub fn max_timestamp() -> AgentTimestamp {
    AgentTimestamp::from_raw_packed(
        MAX_TIMESTAMP_RAW.0,
        MAX_TIMESTAMP_RAW.1,
        MAX_TIMESTAMP_RAW.2,
    )
    .expect("MAX_TIMESTAMP_RAW is a valid packed NaiveDateTime")
}

/// Compares two packed timestamps using `#115`'s exact field order (`0x3913a43..0x3913a62`):
/// signed `i32` packed `ymdf`, then unsigned `u32` `secs`, then unsigned `u32` `frac`.
pub fn cmp_timestamp(a: AgentTimestamp, b: AgentTimestamp) -> Ordering {
    let (a_ymdf, a_secs, a_frac) = a.raw_packed();
    let (b_ymdf, b_secs, b_frac) = b.raw_packed();
    (a_ymdf as i32, a_secs, a_frac).cmp(&(b_ymdf as i32, b_secs, b_frac))
}

/// Computes `#115`'s `now + 6.0s` removal deadline (`0x458e08`, `0x15ed960`, `0x162a9a0`,
/// `0x16290d0`, falling back to `0x4679d0` on calendar overflow).
///
/// Any leap-second nanosecond extension (`frac >= 1_000_000_000`) is consumed without adding
/// an extra second, matching `chrono::NaiveTime::overflowing_add_signed`.
pub fn add_six_seconds(now: AgentTimestamp) -> AgentTimestamp {
    let (ymdf, secs, frac) = now.raw_packed();
    let total_secs = u64::from(secs) + u64::from(REMOVAL_DELAY_SECONDS);
    let day_carry = total_secs / 86_400;
    let next_secs = (total_secs % 86_400) as u32;
    let next_frac = if frac >= 1_000_000_000 {
        frac - 1_000_000_000
    } else {
        frac
    };

    let next_ymdf = if day_carry == 0 {
        ymdf
    } else {
        let year = (ymdf as i32) >> 13;
        let of = (ymdf >> 3) & 0x3ff;
        let ordinal = i64::from(of >> 1);
        let y = i64::from(year) - 1;
        let ce_days = 365 * y + y.div_euclid(4) - y.div_euclid(100)
            + y.div_euclid(400)
            + ordinal
            + day_carry as i64;
        let Ok(ce_i32) = i32::try_from(ce_days) else {
            return max_timestamp();
        };
        if ce_i32 > MAX_CE_DAY {
            return max_timestamp();
        }
        let packed = node115_date_from_ce_days(ce_i32);
        if packed == 0 {
            return max_timestamp();
        }
        packed
    };

    AgentTimestamp::from_raw_packed(next_ymdf, next_secs, next_frac)
        .expect("add_six_seconds produces a valid packed AgentTimestamp")
}

/// One scheduled agent removal stored in `AgentTracker::pending` (`BTreeSet<([u8; 20], Time)>`
/// at tracker `+0x120`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingRemoval {
    /// 20-byte displaced agent address.
    pub agent: Address,
    /// Deadline timestamp; entries with `remove_at <= now` are expired by
    /// [`AgentTracker::expire_pending`].
    pub remove_at: AgentTimestamp,
}

impl Ord for PendingRemoval {
    fn cmp(&self, other: &Self) -> Ordering {
        self.agent
            .cmp(&other.agent)
            .then_with(|| cmp_timestamp(self.remove_at, other.remove_at))
    }
}

impl PartialOrd for PendingRemoval {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Outcome returned by [`AgentTracker::approve_primary`] (`0x3be8990`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrimaryApprovalOutcome {
    /// Accepted (`0x01a2`).
    Approved,
    /// Refused (`0x0054`): agent address is already bound to another owner or to a non-primary
    /// slot of the same owner.
    AgentAlreadyUsed,
}

impl PrimaryApprovalOutcome {
    /// Returns `#115`'s 16-bit status code (`0x01a2` or `0x0054`).
    pub const fn status_code(self) -> u16 {
        match self {
            Self::Approved => STATUS_OK,
            Self::AgentAlreadyUsed => STATUS_PRIMARY_AGENT_ALREADY_USED,
        }
    }
}

/// Outcome returned by [`AgentTracker::approve_named`] (`0x3be7200`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedApprovalOutcome {
    /// Accepted (`0x01a2`).
    Approved,
    /// Refused (`0x0056`): `agent.name.len()` is outside `1..=16`.
    InvalidNameLength,
    /// Refused (`0x0059`): `agent.address` is already bound in `agent_to_user`.
    AgentAlreadyUsed,
    /// Refused (`0x005a`): owner reached or exceeded the saturating extra-agent cap.
    TooManyExtraAgents {
        /// Saturating cap `bonus.saturating_mul(2).saturating_add(3)` written at sret `+0x08`.
        max_allowed: u64,
    },
}

impl NamedApprovalOutcome {
    /// Returns `#115`'s 16-bit status code (`0x01a2`, `0x0056`, `0x0059`, or `0x005a`).
    pub const fn status_code(self) -> u16 {
        match self {
            Self::Approved => STATUS_OK,
            Self::InvalidNameLength => STATUS_INVALID_AGENT_NAME_LEN,
            Self::AgentAlreadyUsed => STATUS_NAMED_AGENT_ALREADY_USED,
            Self::TooManyExtraAgents { .. } => STATUS_TOO_MANY_EXTRA_AGENTS,
        }
    }

    /// Returns the limit payload written at sret `+0x08` on `0x005a`, or `None` otherwise.
    pub const fn max_allowed(self) -> Option<u64> {
        match self {
            Self::TooManyExtraAgents { max_allowed } => Some(max_allowed),
            Self::Approved | Self::InvalidNameLength | Self::AgentAlreadyUsed => None,
        }
    }
}

/// Reconstructed node #115 `AgentTracker` (`0x168` bytes: five `IndexMap` fields at offsets
/// `+0x00`, `+0x48`, `+0x90`, `+0xd8`, and `+0x120`).
///
/// Each map is stored as an ordered `Vec<(Address, V)>` so insertion, in-place replacement,
/// swap-remove, and order-preserving shift-remove match `#115`'s `IndexMap` entry arrays
/// element-for-element.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentTracker {
    /// Tracker `+0x00`: `user -> MainAgent`.
    pub user_to_main_agent: Vec<(Address, MainAgent)>,
    /// Tracker `+0x48`: `user -> Vec<ExtraAgent>`.
    pub user_to_extra_agents: Vec<(Address, Vec<ExtraAgent>)>,
    /// Tracker `+0x90`: reverse lookup `agent -> user`.
    pub agent_to_user: Vec<(Address, Address)>,
    /// Tracker `+0xd8`: per-agent nonce deques `agent -> VecDeque<u64>`.
    pub nonces: Vec<(Address, VecDeque<u64>)>,
    /// Tracker `+0x120`: pending agent removals `user -> BTreeSet<PendingRemoval>`.
    pub pending: Vec<(Address, BTreeSet<PendingRemoval>)>,
}

impl AgentTracker {
    /// Creates an empty `AgentTracker`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes `#115`'s saturating named-agent cap (`0x3be75f6..0x3be761a`):
    /// `bonus.saturating_mul(2).saturating_add(3)`.
    pub const fn extra_agent_limit(bonus: u64) -> u64 {
        bonus.saturating_mul(2).saturating_add(3)
    }

    /// Returns `true` when `owner` matches one of the three `.rodata` unlimited-agent owners
    /// checked at `0x3be761e..0x3be76ac`.
    pub fn is_unlimited_extra_agent_owner(owner: &Address) -> bool {
        UNLIMITED_EXTRA_AGENT_OWNERS.contains(owner)
    }

    /// Looks up the current primary agent for `owner`.
    pub fn main_agent(&self, owner: &Address) -> Option<&MainAgent> {
        self.user_to_main_agent
            .iter()
            .find(|(k, _)| k == owner)
            .map(|(_, v)| v)
    }

    /// Looks up the named extra agents for `owner`.
    pub fn extra_agents(&self, owner: &Address) -> Option<&[ExtraAgent]> {
        self.user_to_extra_agents
            .iter()
            .find(|(k, _)| k == owner)
            .map(|(_, v)| v.as_slice())
    }

    /// Looks up the owner currently bound to `agent` in `agent_to_user`.
    pub fn user_for_agent(&self, agent: &Address) -> Option<Address> {
        self.agent_to_user
            .iter()
            .find(|(k, _)| k == agent)
            .map(|(_, u)| *u)
    }

    /// Looks up the pending removal set for `owner`.
    pub fn pending_for_owner(&self, owner: &Address) -> Option<&BTreeSet<PendingRemoval>> {
        self.pending
            .iter()
            .find(|(k, _)| k == owner)
            .map(|(_, v)| v)
    }

    /// Looks up the nonce deque for `agent`.
    pub fn nonces_for_agent(&self, agent: &Address) -> Option<&VecDeque<u64>> {
        self.nonces.iter().find(|(k, _)| k == agent).map(|(_, v)| v)
    }

    fn schedule_removal(&mut self, owner: Address, displaced: Address, now: AgentTimestamp) {
        let removal = PendingRemoval {
            agent: displaced,
            remove_at: add_six_seconds(now),
        };
        // Insert into the owner's existing set: replacing it would drop
        // removals scheduled earlier in the grace window, leaving those
        // displaced agents in `agent_to_user` forever (expire_pending
        // only removes agents still present in `pending`).
        if let Some((_, existing)) = self.pending.iter_mut().find(|(k, _)| *k == owner) {
            existing.insert(removal);
        } else {
            self.pending.push((owner, BTreeSet::from([removal])));
        }
    }

    /// Reconstructs node #115 `0x3be8660..0x3be8984`: pending-removal expiry sweep.
    ///
    /// Extracts every `(agent, remove_at)` entry with `remove_at <= now` across all owners in
    /// `pending` (order-preserving shift-remove for emptied owners), then iterates due agents
    /// in ascending 20-byte address order, swap-removing each from `agent_to_user` and
    /// (unless present in `preserve_nonces`) swap-removing its deque from `nonces`.
    pub fn expire_pending(&mut self, now: AgentTimestamp, preserve_nonces: &BTreeSet<Address>) {
        let mut due = BTreeSet::new();
        self.pending.retain_mut(|(_, entries)| {
            entries.retain(|entry| {
                if cmp_timestamp(entry.remove_at, now) == Ordering::Greater {
                    true
                } else {
                    due.insert(entry.agent);
                    false
                }
            });
            !entries.is_empty()
        });

        for key in due {
            if let Some(idx) = self.agent_to_user.iter().position(|(k, _)| *k == key) {
                self.agent_to_user.swap_remove(idx);
            }
            if !preserve_nonces.contains(&key) {
                if let Some(idx) = self.nonces.iter().position(|(k, _)| *k == key) {
                    self.nonces.swap_remove(idx);
                }
            }
        }
    }

    /// Reconstructs node #115 `0x3be8990..0x3be8dc1`: primary-agent approval and zero-address
    /// clear.
    ///
    /// - `next.address == [0; 20]`: swap-removes `owner`'s primary entry if present and
    ///   schedules the displaced agent for removal at `now + 6.0s`. `agent_to_user` is not
    ///   modified immediately.
    /// - `next.address` already present in `agent_to_user`: succeeds only if it is already
    ///   bound to `owner` AND is `owner`'s current primary agent (overwriting `MainAgent` in
    ///   place without scheduling); otherwise returns [`PrimaryApprovalOutcome::AgentAlreadyUsed`]
    ///   (`0x0054`).
    /// - Fresh `next.address`: appends `(next.address, owner)` to `agent_to_user`, writes
    ///   `next` into `user_to_main_agent` (in place if `owner` had one, else appended), and
    ///   schedules any displaced agent at `now + 6.0s`.
    pub fn approve_primary(
        &mut self,
        owner: Address,
        now: AgentTimestamp,
        next: MainAgent,
    ) -> PrimaryApprovalOutcome {
        let current = self
            .user_to_main_agent
            .iter()
            .position(|(k, _)| *k == owner);
        let key = next.address;

        let displaced = if key == [0u8; 20] {
            current.map(|idx| self.user_to_main_agent.swap_remove(idx).1)
        } else if let Some((_, bound_user)) = self.agent_to_user.iter().find(|(k, _)| *k == key) {
            let Some(idx) = current else {
                return PrimaryApprovalOutcome::AgentAlreadyUsed;
            };
            if *bound_user != owner || self.user_to_main_agent[idx].1.address != key {
                return PrimaryApprovalOutcome::AgentAlreadyUsed;
            }
            self.user_to_main_agent[idx].1 = next;
            None
        } else {
            self.agent_to_user.push((key, owner));
            match current {
                Some(idx) => Some(core::mem::replace(
                    &mut self.user_to_main_agent[idx].1,
                    next,
                )),
                None => {
                    self.user_to_main_agent.push((owner, next));
                    None
                }
            }
        };

        if let Some(old) = displaced {
            self.schedule_removal(owner, old.address, now);
        }
        PrimaryApprovalOutcome::Approved
    }

    /// Reconstructs node #115 `0x3be7200..0x3be7996`: named extra-agent approval.
    ///
    /// - Checks `1 <= agent.name.len() <= 16` first (`0x0056`).
    /// - Rejects any `agent.address` already present in `agent_to_user` (`0x0059`).
    /// - Looks up or appends an empty `Vec<ExtraAgent>` for `owner`.
    /// - If a row with exact UTF-8 byte equality `row.name == agent.name` exists, overwrites
    ///   it in place (even if at/above the cap), schedules the old address at `now + 6.0s`,
    ///   and appends `(agent.address, owner)` to `agent_to_user`.
    /// - Otherwise checks `rows.len() as u64 >= extra_agent_limit(bonus)` unless `owner` is in
    ///   [`UNLIMITED_EXTRA_AGENT_OWNERS`] (`0x005a` carrying the cap), then pushes `agent` and
    ///   appends `(agent.address, owner)` to `agent_to_user`.
    pub fn approve_named(
        &mut self,
        owner: Address,
        now: AgentTimestamp,
        agent: ExtraAgent,
        bonus: u64,
    ) -> NamedApprovalOutcome {
        if !(MIN_EXTRA_AGENT_NAME_LEN..=MAX_EXTRA_AGENT_NAME_LEN).contains(&agent.name.len()) {
            return NamedApprovalOutcome::InvalidNameLength;
        }
        let key = agent.address;
        if self.agent_to_user.iter().any(|(k, _)| *k == key) {
            return NamedApprovalOutcome::AgentAlreadyUsed;
        }

        let owner_idx = self
            .user_to_extra_agents
            .iter()
            .position(|(k, _)| *k == owner)
            .unwrap_or_else(|| {
                self.user_to_extra_agents.push((owner, Vec::new()));
                self.user_to_extra_agents.len() - 1
            });

        let displaced = if let Some(row) = self.user_to_extra_agents[owner_idx]
            .1
            .iter_mut()
            .find(|r| r.name == agent.name)
        {
            Some(core::mem::replace(row, agent).address)
        } else {
            let cap = Self::extra_agent_limit(bonus);
            if self.user_to_extra_agents[owner_idx].1.len() as u64 >= cap
                && !Self::is_unlimited_extra_agent_owner(&owner)
            {
                return NamedApprovalOutcome::TooManyExtraAgents { max_allowed: cap };
            }
            self.user_to_extra_agents[owner_idx].1.push(agent);
            None
        };

        if let Some(old_addr) = displaced {
            self.schedule_removal(owner, old_addr, now);
        }
        self.agent_to_user.push((key, owner));
        NamedApprovalOutcome::Approved
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_wire::{serialize_extra_agent_pretty_json, serialize_main_agent_pretty_json};

    #[test]
    fn unit_lifecycle_and_wire_interop() {
        let mut tracker = AgentTracker::new();
        let owner = [0x11; 20];
        let a1 = [0x22; 20];
        let a2 = [0x33; 20];
        let now = AgentTimestamp::from_ymd_hms_nano(2025, 1, 2, 23, 59, 55, 0).unwrap();
        let exp = AgentTimestamp::from_ymd_hms_nano(2025, 6, 1, 0, 0, 0, 0).unwrap();

        assert_eq!(
            tracker.approve_primary(
                owner,
                now,
                MainAgent {
                    valid_until: Some(exp),
                    address: a1,
                }
            ),
            PrimaryApprovalOutcome::Approved
        );
        assert_eq!(tracker.user_for_agent(&a1), Some(owner));
        assert!(
            serialize_main_agent_pretty_json(tracker.main_agent(&owner).unwrap())
                .contains("2025-06-01T00:00:00")
        );

        assert_eq!(
            tracker.approve_named(
                owner,
                now,
                ExtraAgent {
                    name: "desk-1".to_string(),
                    valid_until: None,
                    address: a2,
                },
                0
            ),
            NamedApprovalOutcome::Approved
        );
        assert!(
            serialize_extra_agent_pretty_json(&tracker.extra_agents(&owner).unwrap()[0])
                .contains("\"n\": \"desk-1\"")
        );

        // Clearing primary schedules a1 at 2025-01-03T00:00:01.
        assert_eq!(
            tracker.approve_primary(
                owner,
                now,
                MainAgent {
                    valid_until: None,
                    address: [0u8; 20],
                }
            ),
            PrimaryApprovalOutcome::Approved
        );
        let due_at = AgentTimestamp::from_ymd_hms_nano(2025, 1, 3, 0, 0, 1, 0).unwrap();
        assert_eq!(
            tracker.pending_for_owner(&owner),
            Some(&BTreeSet::from([PendingRemoval {
                agent: a1,
                remove_at: due_at,
            }]))
        );

        // Expiring at due_at removes a1 from pending and agent_to_user.
        tracker.expire_pending(due_at, &BTreeSet::new());
        assert!(tracker.pending.is_empty());
        assert_eq!(tracker.user_for_agent(&a1), None);
        assert_eq!(tracker.user_for_agent(&a2), Some(owner));
    }
}
