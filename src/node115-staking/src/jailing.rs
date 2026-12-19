//! Independently authored Rust reconstruction of node #115 validator jailing
//! and unjailing (`l1/src/c_staking/jailing.rs`: `0x3c3c260`, `0x3c35a10`,
//! `0x3c35fe0`; evidence packet `RE-008-node115-staking-jailing`).

use std::collections::{BTreeMap, BTreeSet};

use crate::error_text::{
    JAILED_UNTIL_DISCRIMINANT, MANUAL_UNJAIL_DISCRIMINANT, MANUAL_UNJAIL_INTERVAL_BITS,
};

pub type Address = [u8; 20];

/// Status discriminants observed in `0x3c3c260` (`jailing.rs:38`).
pub const STATUS_OK: u16 = 0x1a2;
pub const STATUS_DISABLED: u16 = 0x99;
pub const STATUS_MANUAL_UNJAIL_COOLDOWN: u16 = MANUAL_UNJAIL_DISCRIMINANT; // 0x9f (159)
pub const STATUS_JAILED_UNTIL: u16 = JAILED_UNTIL_DISCRIMINANT; // 0xa0 (160)

/// 300.0 seconds (`0x4072c00000000000` at `.rodata` `0x458f40`).
pub const MANUAL_UNJAIL_INTERVAL_SECS: u32 = 300;

/// 12-byte lexicographically compared timestamp observed in `0x3c3cdb6..0x3c3ce86`:
/// signed `i32` field (`setg`) followed by two unsigned `u32` fields (`seta`, `ja`).
/// Represents `(day_or_epoch_i32, sec_u32, subsec_nanos_u32)` or equivalent
/// monotonic triple with `add_seconds` on seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct JailingTime {
    pub major: i32,
    pub seconds: u32,
    pub nanos: u32,
}

impl JailingTime {
    /// 1970-01-01T00:00:00 (day 719,163). #115's state deserializers store chrono's packed
    /// `0xf6401a` for an absent time key (RE-008-node115-profile-clock-global-default).
    pub const EPOCH: Self = Self::new(719_163, 0, 0);

    pub const fn new(major: i32, seconds: u32, nanos: u32) -> Self {
        Self {
            major,
            seconds,
            nanos,
        }
    }

    pub fn add_seconds(self, secs: u32) -> Self {
        self.cooldown_deadline(u64::from(secs), 0)
    }

    // 0x3d66200, shared by profile changes and manual unjail.
    pub(crate) fn cooldown_deadline(self, seconds: u64, remainder: u32) -> Self {
        const BILLION: u64 = 1_000_000_000;
        let duration = seconds
            .saturating_mul(BILLION)
            .saturating_add(u64::from(remainder))
            .min(i64::MAX as u64);
        let mut nanos = duration + u64::from(self.nanos);
        if u64::from(self.nanos) >= BILLION {
            // 0x162a9c9..0x162aa12 keeps the extended fraction until
            // the extra second ends, then consumes it exactly once.
            if nanos < 2 * BILLION {
                return Self {
                    nanos: nanos as u32,
                    ..self
                };
            }
            nanos -= BILLION;
        }
        let mut end = crate::delegation::add_secs_saturating(self, nanos / BILLION);
        if end.major > 95_745_399 {
            // 0x3d662f8 selects the date maximum only on failed addition.
            return Self::new(95_745_399, 86_399, 999_999_999);
        }
        end.nanos = (nanos % BILLION) as u32;
        end
    }
}

impl Default for JailingTime {
    /// chrono's `NaiveDateTime::default()`, the value #115 deserializes for an absent time key.
    fn default() -> Self {
        Self::EPOCH
    }
}

/// Three action arms dispatched by `0x3c3c260` (`BYTE PTR [r12]` = `0`, `1`, `2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JailingAction {
    /// Arm `0`: validator requests manual unjail at `now`.
    ManualUnjail,
    /// Arm `1`: validator self-jails (`jail_until = None`).
    SelfJail,
    /// Arm `2`: peer votes to jail `target` until `jail_until`.
    VoteToJail {
        target: Address,
        jail_until: JailingTime,
    },
}

/// Errors returned by `0x3c3c260` with exact node #115 discriminants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JailingError {
    /// Status `0x99`: validator is in `disabled_validators` (`state+0x1e8`).
    Disabled,
    /// Status `0xa0` (160): `jailed_until > now`.
    JailedUntil(JailingTime),
    /// Status `0x9f` (159): `last_manual_unjail + 300s > now`.
    ManualUnjailCooldown,
}

impl JailingError {
    pub const fn status_code(self) -> u16 {
        match self {
            JailingError::Disabled => STATUS_DISABLED,
            JailingError::JailedUntil(_) => STATUS_JAILED_UNTIL,
            JailingError::ManualUnjailCooldown => STATUS_MANUAL_UNJAIL_COOLDOWN,
        }
    }
}

/// The optional projection treats a missing timestamp as a stop before
/// any dated votes. The live path below already has concrete timestamps.
pub fn weighted_median_jail_until(entries: &[(Option<JailingTime>, u64)]) -> Option<JailingTime> {
    let mut rows = entries
        .iter()
        .map(|&(time, weight)| Some((time?, weight)))
        .collect::<Option<Vec<_>>>()?;
    dated_median(&mut rows)
}

// 0x3c3cf23 calls 0x4375f50 for 2..=20 rows. Equal timestamps
// reach the unsigned weight comparison at 0x4376028 and 0x4376080.
fn order_jail_votes(rows: &mut [(JailingTime, u64)]) {
    rows.sort();
}

// 0x3c3c8bc..0x3c3c938 sums with saturation, then accepts exact half.
fn dated_median(sorted: &mut [(JailingTime, u64)]) -> Option<JailingTime> {
    order_jail_votes(sorted);
    let total_stake = sorted
        .iter()
        .fold(0u64, |acc, (_, w)| acc.saturating_add(*w));

    let mut cum = 0u64;
    for &(time, weight) in sorted.iter() {
        cum = cum.saturating_add(weight);
        if (cum & (1u64 << 63)) != 0 || cum.wrapping_mul(2) >= total_stake {
            return Some(time);
        }
    }
    None
}

/// Value-level model of the node #115 jailing state mutated by `0x3c3c260`,
/// `0x3c35a10`, and `0x3c35fe0`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JailingState {
    /// Signer addresses from validator records (+0xd0). Values double as
    /// weights only when the caller uses the single-snapshot convenience API.
    pub active_validators: BTreeMap<Address, u64>,
    /// Disabled validators that cannot manually unjail (`state+0x1e8`).
    pub disabled_validators: BTreeSet<Address>,
    /// Signer addresses resolved (0x451d7f0) from the owner keys of chain-set selector A
    /// `0x46f3fc0`, which both 0x3c3c5ab (vote target) and 0x3c3cc04 (manual unjail) call. The
    /// self-jail guard of `jail_validator` reads selector B instead; pass that as `guard_blocks_exempt`.
    pub exempt_validators: BTreeSet<Address>,
    /// Currently jailed validators (`state+0x180`).
    pub jailed_validators: BTreeSet<Address>,
    /// Per-validator minimum jail-until timestamps (`state+0x1a8`).
    pub jailed_until: BTreeMap<Address, JailingTime>,
    /// Last manual unjail timestamp per validator (`state+0x1c8`).
    pub last_manual_unjail: BTreeMap<Address, JailingTime>,
    /// Peer jail votes: `target -> (voter -> proposed_jail_until)` (`state+0x98`).
    pub jail_votes: BTreeMap<Address, BTreeMap<Address, JailingTime>>,
}

// 0x3c3ca33..0x3c3cf05. Resolve protected keys only for a live jail.
// A failed occupied-entry check must preserve the previous timestamp.
pub(crate) fn manual_unjail(
    signer: Address,
    now: JailingTime,
    retired: bool,
    is_exempt: impl FnOnce() -> bool,
    jailed: &mut BTreeSet<Address>,
    deadlines: &BTreeMap<Address, JailingTime>,
    history: &mut BTreeMap<Address, JailingTime>,
) -> Result<(), JailingError> {
    if retired {
        return Err(JailingError::Disabled);
    }
    if !jailed.contains(&signer) {
        return Ok(());
    }
    if !is_exempt() {
        if let Some(&until) = deadlines.get(&signer)
            && until > now
        {
            return Err(JailingError::JailedUntil(until));
        }
        let entry = history.entry(signer);
        if let std::collections::btree_map::Entry::Occupied(ref last) = entry
            && last.get().add_seconds(MANUAL_UNJAIL_INTERVAL_SECS) > now
        {
            return Err(JailingError::ManualUnjailCooldown);
        }
        entry.insert_entry(now);
    }
    jailed.remove(&signer);
    Ok(())
}

impl JailingState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies that the crate constant matches the binary `.rodata` bit pattern.
    pub fn manual_unjail_interval_f64() -> f64 {
        f64::from_bits(MANUAL_UNJAIL_INTERVAL_BITS)
    }

    /// Reconstructs `0x3c35a10` (`jail_validator`): protected/exempt validators
    /// are guarded against jailing when `guard_blocks_exempt` is true; otherwise
    /// inserts into `jailed_validators` and records `jailed_until` if `Some`.
    ///
    /// `Some(t)` stores `max(existing, t)`, not an overwrite: the tail of
    /// `0x3c35a10` (`0x3c35f54..0x3c35fc0`) loads the stored 12-byte Time,
    /// compares it lexicographically with the new Time (signed `major`,
    /// unsigned `seconds`, unsigned `nanos`) and writes the new Time only if
    /// new > existing. `None` leaves `jailed_until` untouched (the tail
    /// returns at `0x3c35f61` without touching the map). This matters because
    /// manual unjail (`0x3c3c260`) never removes `jailed_until`, so a stale
    /// later entry survives an unjail and must win a later re-vote carrying
    /// an earlier median.
    pub fn jail_validator(
        &mut self,
        validator: Address,
        until: Option<JailingTime>,
        guard_blocks_exempt: bool,
    ) -> bool {
        if guard_blocks_exempt && self.exempt_validators.contains(&validator) {
            return false;
        }
        record_jail(
            &mut self.jailed_validators,
            &mut self.jailed_until,
            validator,
            until,
        );
        true
    }

    /// Reconstructs `0x3c3c260` (`Jailing::apply_action`).
    pub fn apply_action(
        &mut self,
        signer: Address,
        now: JailingTime,
        action: JailingAction,
        guard_blocks_exempt: bool,
    ) -> Result<(), JailingError> {
        match action {
            JailingAction::ManualUnjail => manual_unjail(
                signer,
                now,
                self.disabled_validators.contains(&signer),
                || self.exempt_validators.contains(&signer),
                &mut self.jailed_validators,
                &self.jailed_until,
                &mut self.last_manual_unjail,
            ),
            JailingAction::SelfJail => {
                self.jail_validator(signer, None, guard_blocks_exempt);
                Ok(())
            }
            JailingAction::VoteToJail { target, jail_until } => {
                self.vote_to_jail(signer, target, jail_until, None);
                Ok(())
            }
        }
    }

    /// RE-010 arm 60. Only the target is looked up in +0xd0. The dispatcher
    /// passes the separate weights materialized at 0x3c3c585. For a combined
    /// state projection, `None` uses the weights in `active_validators`.
    pub fn vote_to_jail(
        &mut self,
        signer: Address,
        target: Address,
        until: JailingTime,
        weights: Option<&BTreeMap<Address, u64>>,
    ) {
        let weights = weights.unwrap_or(&self.active_validators);
        if !self.active_validators.contains_key(&target) || self.exempt_validators.contains(&target)
        {
            return;
        }
        if let Some(median) = submit_vote(&mut self.jail_votes, signer, target, until, weights) {
            self.jail_validator(target, Some(median), false);
        }
    }

    /// Drop expired vote targets before pruning jail and cooldown times (0x3c35fe0).
    pub fn expire_and_prune(&mut self, now: JailingTime) {
        prune_jail_votes(now, &mut self.jail_votes);
        prune_jail_times(now, &mut self.jailed_until, &mut self.last_manual_unjail);
    }
}

// 0x3c361f5 (+0x1a8) and 0x3c36429 (+0x1c8). Only the latter stores
// the start of an interval. Neither pass changes jail membership.
pub(crate) fn prune_jail_times(
    now: JailingTime,
    deadlines: &mut BTreeMap<Address, JailingTime>,
    history: &mut BTreeMap<Address, JailingTime>,
) {
    deadlines.retain(|_, until| *until > now);
    history.retain(|_, last| last.add_seconds(MANUAL_UNJAIL_INTERVAL_SECS) > now);
}

// 0x4230410 and 0x3d3bb60 scan timestamps. A single future proposal
// preserves the entire target, including votes whose deadlines have passed.
pub(crate) fn prune_jail_votes(
    now: JailingTime,
    pending: &mut BTreeMap<Address, BTreeMap<Address, JailingTime>>,
) {
    pending.retain(|_, votes| votes.values().any(|&until| until > now));
}

pub(crate) fn record_jail(
    jailed: &mut BTreeSet<Address>,
    deadlines: &mut BTreeMap<Address, JailingTime>,
    validator: Address,
    until: Option<JailingTime>,
) {
    jailed.insert(validator);
    if let Some(t) = until {
        // 0x3c35fa5..0x3c35fc9 compares all three fields before replacing.
        let deadline = deadlines.entry(validator).or_insert(t);
        *deadline = (*deadline).max(t);
    }
}

pub(crate) fn submit_vote(
    pending: &mut BTreeMap<Address, BTreeMap<Address, JailingTime>>,
    signer: Address,
    target: Address,
    until: JailingTime,
    weights: &BTreeMap<Address, u64>,
) -> Option<JailingTime> {
    if !weights.contains_key(&signer) {
        return None;
    }
    // The unit-key tracker counts this signer's pending votes when
    // starting a new target (0x4353610, 0x368ffa4). Replacements bypass it.
    if pending.get(&target).is_none_or(BTreeMap::is_empty)
        && pending.values().filter(|v| v.contains_key(&signer)).count() > 0x897
    {
        return None;
    }
    let votes = pending.entry(target).or_default();
    let had_quorum = quorum(weights, votes);
    votes.insert(signer, until);
    if had_quorum || !quorum(weights, votes) {
        return None;
    }
    // 0x3676a30 drains this target on the first crossing. 0x3d6f520
    // walks the submitted timestamps, skipping keys absent from weights.
    let votes = pending.remove(&target).unwrap();
    let mut weighted: Vec<_> = votes
        .into_iter()
        .filter_map(|(voter, time)| weights.get(&voter).map(|&stake| (time, stake)))
        .collect();
    dated_median(&mut weighted)
}

// 0x43516d0 and 0x422e280 use checked sums and compare widened products.
fn quorum(weights: &BTreeMap<Address, u64>, votes: &BTreeMap<Address, JailingTime>) -> bool {
    let selected = votes
        .keys()
        .filter_map(|v| weights.get(v))
        .copied()
        .try_fold(0u64, u64::checked_add);
    let total = weights.values().copied().try_fold(0u64, u64::checked_add);
    matches!((selected, total), (Some(s), Some(t)) if 3 * u128::from(s) > 2 * u128::from(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(b: u8) -> Address {
        let mut a = [0u8; 20];
        a[19] = b;
        a
    }

    #[test]
    fn jail_vote_order_breaks_timestamp_ties_by_unsigned_stake() {
        let t = JailingTime::new(1, 0, 0);
        let early = JailingTime::new(-1, 86_399, 0);
        let late = JailingTime::new(1, 0, 1);
        // Force both an adjacent swap and a shift past multiple equal dates.
        let mut rows = [(t, u64::MAX), (t, 1 << 63), (t, 1), (late, 0), (early, 1)];
        assert_eq!(dated_median(&mut rows), Some(t));
        assert_eq!(
            rows,
            [(early, 1), (t, 1), (t, 1 << 63), (t, u64::MAX), (late, 0)]
        );
        for n in [2, 20, 21] {
            let mut ties: Vec<_> = (0..n).rev().map(|w| (t, w)).collect();
            assert_eq!(dated_median(&mut ties), Some(t));
            assert!(ties.iter().map(|row| row.1).eq(0..n));
        }
    }

    #[test]
    fn weighted_median_matches_none_short_circuit_and_2x_threshold() {
        let t1 = JailingTime::new(100, 10, 0);
        let t2 = JailingTime::new(100, 20, 0);

        // A missing date stops the optional projection (`0x3c3c90e`).
        assert_eq!(
            weighted_median_jail_until(&[(None, 10), (Some(t1), 100)]),
            None
        );

        // All Some entries: picks first time where 2 * cum >= total_stake.
        assert_eq!(
            weighted_median_jail_until(&[(Some(t1), 40), (Some(t2), 60)]),
            Some(t2)
        );
        assert_eq!(
            weighted_median_jail_until(&[(Some(t1), 50), (Some(t2), 50)]),
            Some(t1)
        );

        // Overflow guard (`cum >= 2^63` triggers immediately via `js`).
        assert_eq!(
            weighted_median_jail_until(&[(Some(t1), 1u64 << 63), (Some(t2), 1)]),
            Some(t1)
        );
    }

    #[test]
    fn manual_unjail_enforces_disabled_jail_until_cooldown_and_exempt_bypass() {
        assert_eq!(JailingState::manual_unjail_interval_f64(), 300.0);
        let mut st = JailingState::new();
        let v1 = addr(1);
        let v_disabled = addr(2);
        let v_exempt = addr(3);
        let t0 = JailingTime::new(20_000, 1_000, 0);
        let t_until = JailingTime::new(20_000, 1_200, 0);

        st.disabled_validators.insert(v_disabled);
        st.exempt_validators.insert(v_exempt);
        st.jailed_validators.insert(v1);
        st.jailed_until.insert(v1, t_until);

        // Disabled validator -> 0x99 even if not jailed.
        assert_eq!(
            st.apply_action(v_disabled, t0, JailingAction::ManualUnjail, false),
            Err(JailingError::Disabled)
        );
        assert_eq!(JailingError::Disabled.status_code(), 0x99);

        // Before jailed_until -> 0xa0 (160) with payload Time.
        assert_eq!(
            st.apply_action(v1, t0, JailingAction::ManualUnjail, false),
            Err(JailingError::JailedUntil(t_until))
        );
        assert_eq!(JailingError::JailedUntil(t_until).status_code(), 0xa0);

        // Exactly at jailed_until (`>` is strict) -> succeeds and records last_manual_unjail.
        assert_eq!(
            st.apply_action(v1, t_until, JailingAction::ManualUnjail, false),
            Ok(())
        );
        assert!(!st.jailed_validators.contains(&v1));

        // Self-jail immediately and attempt manual unjail at +299s -> 0x9f (159).
        assert_eq!(
            st.apply_action(v1, t_until.add_seconds(10), JailingAction::SelfJail, false),
            Ok(())
        );
        assert!(st.jailed_validators.contains(&v1));
        assert_eq!(
            st.apply_action(
                v1,
                t_until.add_seconds(299),
                JailingAction::ManualUnjail,
                false
            ),
            Err(JailingError::ManualUnjailCooldown)
        );
        assert_eq!(JailingError::ManualUnjailCooldown.status_code(), 0x9f);

        // At exactly +300s (`>` is strict) -> succeeds!
        assert_eq!(
            st.apply_action(
                v1,
                t_until.add_seconds(300),
                JailingAction::ManualUnjail,
                false
            ),
            Ok(())
        );
        assert!(!st.jailed_validators.contains(&v1));

        // Exempt validator bypasses both jailed_until and cooldown.
        st.jailed_validators.insert(v_exempt);
        st.jailed_until.insert(v_exempt, t_until.add_seconds(9999));
        assert_eq!(
            st.apply_action(v_exempt, t0, JailingAction::ManualUnjail, false),
            Ok(())
        );
        assert!(!st.jailed_validators.contains(&v_exempt));
    }

    #[test]
    fn peer_vote_limit_counts_only_pending_targets_for_this_signer() {
        let mut st = JailingState::new();
        let voter = addr(1);
        let target = addr(2);
        let next = addr(3);
        let until = JailingTime::new(719_163, 200, 1);
        let weights = BTreeMap::from([(voter, 1), (addr(4), 10)]);
        st.active_validators.extend([(target, 1), (next, 1)]);
        for i in 0..2199u32 {
            let mut key = [1; 20];
            key[..4].copy_from_slice(&i.to_le_bytes());
            st.jail_votes.insert(key, BTreeMap::from([(voter, until)]));
        }
        st.jail_votes
            .insert(addr(5), BTreeMap::from([(addr(4), until)]));
        st.vote_to_jail(voter, target, until, Some(&weights));
        assert_eq!(st.jail_votes[&target][&voter], until);
        st.vote_to_jail(voter, next, until, Some(&weights));
        assert!(!st.jail_votes.contains_key(&next));
        st.vote_to_jail(voter, target, until.add_seconds(1), Some(&weights));
        assert_eq!(st.jail_votes[&target][&voter], until.add_seconds(1));
    }

    #[test]
    fn cooldown_clamps_to_the_last_representable_instant() {
        let mut st = JailingState::new();
        let signer = addr(1);
        let final_time = JailingTime::new(95_745_399, 86_399, 999_999_999);
        st.last_manual_unjail.insert(signer, final_time);
        st.jailed_validators.insert(signer);
        assert_eq!(
            st.apply_action(signer, final_time, JailingAction::ManualUnjail, false),
            Ok(())
        );
        assert!(st.jailed_validators.is_empty());
    }

    #[test]
    fn peer_votes_jail_when_all_stake_votes_and_prune_removes_expired() {
        let mut st = JailingState::new();
        let v1 = addr(1);
        let v2 = addr(2);
        let t_now = JailingTime::new(100, 50, 0);
        let t_early = JailingTime::new(100, 200, 0);
        let t_late = JailingTime::new(100, 400, 0);
        st.active_validators.insert(v1, 40);
        st.active_validators.insert(v2, 60);

        // Only v1 voted, below the strict two-thirds threshold.
        st.apply_action(
            v1,
            t_now,
            JailingAction::VoteToJail {
                target: v1,
                jail_until: t_early,
            },
            true,
        )
        .unwrap();
        assert!(!st.jailed_validators.contains(&v1));

        // v2 votes with weight 60 -> weighted median selects t_late (40 < 50 <= 100).
        st.apply_action(
            v2,
            t_now,
            JailingAction::VoteToJail {
                target: v1,
                jail_until: t_late,
            },
            true,
        )
        .unwrap();
        assert!(st.jailed_validators.contains(&v1));
        assert_eq!(st.jailed_until.get(&v1), Some(&t_late));

        // Expire & prune at t_late removes expired jailed_until entry.
        st.expire_and_prune(t_late);
        assert!(!st.jailed_until.contains_key(&v1));
    }

    #[test]
    fn vote_jail_keeps_later_jail_until_on_revote_with_earlier_time() {
        // Regression: native `jail_validator` (0x3c35a10 tail) stores
        // max(existing, new); it must not overwrite a later stale entry
        // left behind by a manual unjail (0x3c3c260 never removes it).
        let mut st = JailingState::new();
        let v1 = addr(1);
        let v2 = addr(2);
        let t_now = JailingTime::new(100, 50, 0);
        let t2 = JailingTime::new(100, 400, 0); // later
        let t1 = JailingTime::new(100, 200, 0); // earlier
        st.active_validators.insert(v1, 40);
        st.active_validators.insert(v2, 60);

        // Both vote to jail v1 until T2 -> median T2.
        st.apply_action(
            v1,
            t_now,
            JailingAction::VoteToJail {
                target: v1,
                jail_until: t2,
            },
            false,
        )
        .unwrap();
        st.apply_action(
            v2,
            t_now,
            JailingAction::VoteToJail {
                target: v1,
                jail_until: t2,
            },
            false,
        )
        .unwrap();
        assert!(st.jailed_validators.contains(&v1));
        assert_eq!(st.jailed_until.get(&v1), Some(&t2));

        // Manual unjail exactly at T2 -> Ok; jailed_until T2 lingers.
        assert_eq!(
            st.apply_action(v1, t2, JailingAction::ManualUnjail, false),
            Ok(())
        );
        assert_eq!(st.jailed_until.get(&v1), Some(&t2));

        // Re-vote with the earlier T1. The 60-stake voter votes first so the
        // median is T1 already on the first re-vote (entries (T1, 60),
        // (T2, 40): cum 60, 2*60 >= 100). Native keeps max(T2, T1) = T2.
        st.apply_action(
            v2,
            t_now,
            JailingAction::VoteToJail {
                target: v1,
                jail_until: t1,
            },
            false,
        )
        .unwrap();
        st.apply_action(
            v1,
            t_now,
            JailingAction::VoteToJail {
                target: v1,
                jail_until: t1,
            },
            false,
        )
        .unwrap();
        assert!(st.jailed_validators.contains(&v1));
        assert_eq!(st.jailed_until.get(&v1), Some(&t2));

        // Manual unjail in the (T1, T2) window: native -> 0xa0 JailedUntil(T2),
        // not 0x9f ManualUnjailCooldown.
        let now_mid = JailingTime::new(100, 300, 0);
        let err = st
            .apply_action(v1, now_mid, JailingAction::ManualUnjail, false)
            .unwrap_err();
        assert_eq!(err, JailingError::JailedUntil(t2));
        assert_eq!(err.status_code(), 0xa0);
    }
}
