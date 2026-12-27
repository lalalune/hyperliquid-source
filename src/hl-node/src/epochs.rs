//! The stakes of earlier rounds, `EpochTracker` in #115.
//!
//! An epoch is the round of a stored row. The stake that counts for a user is
//! the least of the epoch, so `tokenDelegate` needs to know which one it is in.
//! The rules are those of `node115_staking::snapshot`.

use std::collections::{BTreeMap, BTreeSet};

use action_wire::Address;
use node115_staking::delegation::{ActiveValidatorStake, DelegationState};
use node115_staking::snapshot::history::{HistoryRows, StakeHistory};
use node115_staking::snapshot::membership::{HistoryPolicy, StakeRow};
use node115_staking::validator_lifecycle::ValidatorLifecycleState;

use crate::ledgers::{put, take};

type Stakes = Vec<(Address, (u64, u64))>;

pub struct EpochTracker {
    /// `+0x48` of `c_staking`. Its anchor is the round of the last hard fork.
    pub history: StakeHistory<StakeRow>,
    /// Rounds from one row to the next (`+0x70`). #115 reads it from the state,
    /// where it is not 0. Here 0 means that the state has no epochs.
    pub period: u64,
    /// How many rows stay (`+0x78`).
    pub n_keep: usize,
    /// Round of the current block (`+0x80`).
    pub current_round: u64,
    /// How many validators count. Each new row gets a copy (`0x420b9d4`).
    pub limit: Option<usize>,
    /// Per-row copy of `S+0xdb8` (`l1_validators.members`) stored at
    /// `StakeRow + 0x30` by `0x420b9c0`. Rows absent here fall back to live
    /// `l1_validators.members`.
    pub row_validators: BTreeMap<u64, BTreeSet<Address>>,
    /// Historical `jailed_signers` snapshots (`S+0xed8`), maintained by
    /// `0x420b900` (hardfork restore `0x3c12946`) and `0x420bba0` (end-of-block
    /// `0x3c3fb29`).
    pub jailed_history: BTreeMap<u64, BTreeSet<Address>>,
    /// Rounds between jailed-signer snapshots (`S+0xf00`). 0 inherits `period`
    /// when `jailed_n_keep == 0` and `is_set()`.
    pub jailed_period: u64,
    /// Maximum jailed-signer snapshots kept (`S+0xf20`). 0 inherits `n_keep`
    /// when `jailed_period == 0` and `is_set()`.
    pub jailed_n_keep: usize,
}

impl Default for EpochTracker {
    fn default() -> Self {
        let history = StakeHistory { rows: HistoryRows::Ring(Default::default()), anchor: 0 };
        Self {
            history,
            period: 0,
            n_keep: 0,
            current_round: 0,
            limit: None,
            row_validators: BTreeMap::new(),
            jailed_history: BTreeMap::new(),
            jailed_period: 0,
            jailed_n_keep: 0,
        }
    }
}

impl EpochTracker {
    pub fn is_set(&self) -> bool {
        self.period != 0
    }

    /// The round of the row that counts now.
    pub fn epoch(&self) -> Option<u64> {
        self.history.resolve(self.current_round).map(|(&round, _)| round)
    }

    /// `0x54838f5`
    pub(crate) fn begin_block(&mut self, round: u64) {
        // The jailed-signer tracker has its own period (`jailed_period`), so
        // the current round must advance even when the stake epochs are unset;
        // otherwise `end_block_with_members` ticks it at a stale round forever.
        self.current_round = round;
    }

    /// #115 writes this row at the start of every hardfork (`0x3c12946`), so its state always has one.
    /// A state stored without the history gets it before the first block adds a row of its own.
    /// Otherwise no row is left for the rounds after a restart, which look at the hardfork's first.
    pub(crate) fn fill_jailed_start(&mut self, jailed_signers: &BTreeSet<Address>) {
        if self.is_set() && !self.rows().is_empty() && self.jailed_history.is_empty() {
            self.record_jailed_snapshot(self.history.anchor, jailed_signers);
        }
    }

    fn effective_jailed_policy(&self) -> Option<(u64, usize)> {
        if self.jailed_period != 0 || self.jailed_n_keep != 0 {
            Some((self.jailed_period, self.jailed_n_keep))
        } else if self.is_set() {
            Some((self.period, self.n_keep))
        } else {
            None
        }
    }

    fn prune_row_validators(&mut self) {
        let kept: BTreeSet<u64> = self.rows().into_iter().map(|(round, _)| round).collect();
        self.row_validators.retain(|round, _| kept.contains(round));
    }

    /// `0x420b9c0`: unconditionally capture a stake row and its `row + 0x30`
    /// `l1_validators.members` copy at `round`, evicting oldest rows past `n_keep`.
    pub fn record_stake_snapshot(
        &mut self,
        round: u64,
        live: &DelegationState,
        l1_members: &BTreeSet<Address>,
    ) {
        self.history.capture(round, self.limit, live, self.n_keep);
        if self.rows().iter().any(|&(r, _)| r == round) {
            self.row_validators.insert(round, l1_members.clone());
        }
        self.prune_row_validators();
    }

    /// `0x420b900`: unconditionally capture `jailed_signers` into `S+0xed8` at
    /// `round` (called at hardfork restore `0x3c12946` after `restore_jailed_signers`)
    /// and evict oldest rows while `len > n_keep`.
    pub fn record_jailed_snapshot(&mut self, round: u64, jailed_signers: &BTreeSet<Address>) {
        if let Some((_, n_keep)) = self.effective_jailed_policy() {
            self.jailed_history.insert(round, jailed_signers.clone());
            while self.jailed_history.len() > n_keep {
                self.jailed_history.pop_first();
            }
        }
    }

    /// `0x420bba0`: end-of-block jailed-signer snapshot (`0x3c3fb29`). Captures
    /// when `jailed_history` is empty or `round >= last.saturating_add(interval)`.
    pub fn tick_jailed_history(&mut self, round: u64, jailed_signers: &BTreeSet<Address>) {
        if let Some((interval, n_keep)) = self.effective_jailed_policy() {
            let due = match self.jailed_history.last_key_value() {
                None => true,
                Some((&last_round, _)) => round >= last_round.saturating_add(interval),
            };
            if due {
                self.jailed_history.insert(round, jailed_signers.clone());
                while self.jailed_history.len() > n_keep {
                    self.jailed_history.pop_first();
                }
            }
        }
    }

    /// The first round of a hardfork is the epoch that counts, whatever the
    /// period is (`0x2addbaf..0x2addbc0`, `0x3c12923`).
    pub(crate) fn begin_hardfork_with_members(
        &mut self,
        round: u64,
        live: &DelegationState,
        l1_members: &BTreeSet<Address>,
    ) {
        self.history.anchor = round;
        if self.is_set() {
            self.record_stake_snapshot(round, live, l1_members);
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn begin_hardfork(&mut self, round: u64, live: &DelegationState) {
        self.history.anchor = round;
        if self.is_set() {
            self.history.capture(round, self.limit, live, self.n_keep);
            self.prune_row_validators();
        }
    }

    /// `0x3c3fb29` (`0x420bba0`) followed by `0x3c3fc34` / `0x3c3fc80` (`0x420b9c0`),
    /// in the staking work at the end of a block.
    pub(crate) fn end_block_with_members(
        &mut self,
        validators: &mut ValidatorLifecycleState,
        live: &DelegationState,
        l1_members: &BTreeSet<Address>,
    ) {
        let round = self.current_round;
        self.tick_jailed_history(round, &validators.jailed_signers);
        if self.is_set() {
            let policy = HistoryPolicy { interval: self.period, capacity: self.n_keep };
            let before_rows = self.rows();
            let before_has_round = before_rows.iter().any(|&(r, _)| r == round);
            let before_len = before_rows.len();
            let before_last = before_rows.last().map(|&(r, _)| r);
            self.history.tick_retirements(validators, policy, round, round, self.limit, live);
            let after_rounds: BTreeSet<u64> = self.rows().into_iter().map(|(r, _)| r).collect();
            let captured = after_rounds.contains(&round)
                && (!before_has_round || before_last != Some(round) || after_rounds.len() != before_len);
            if captured {
                self.row_validators.insert(round, l1_members.clone());
            }
            self.row_validators.retain(|r, _| after_rounds.contains(r));
        }
    }

    /// `0x3c3fc34`, in the staking work at the end of a block. Adds a row when
    /// one is due, and forgets signers that were retired before the epoch.
    #[cfg(test)]
    pub(crate) fn end_block(&mut self, validators: &mut ValidatorLifecycleState, live: &DelegationState) {
        let round = self.current_round;
        self.tick_jailed_history(round, &validators.jailed_signers);
        if self.is_set() {
            let policy = HistoryPolicy { interval: self.period, capacity: self.n_keep };
            self.history.tick_retirements(validators, policy, round, round, self.limit, live);
            self.prune_row_validators();
        }
    }

    pub fn rows(&self) -> Vec<(u64, &StakeRow)> {
        match &self.history.rows {
            HistoryRows::Ring(rows) => rows.iter().map(|(round, row)| (*round, row)).collect(),
            HistoryRows::Tree(rows) => rows.iter().map(|(round, row)| (*round, row)).collect(),
        }
    }

    /// All zero bytes for the default.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.period, (self.n_keep, self.current_round)));
        put(&mut out, (self.history.anchor, self.limit));
        let rows = self.rows().into_iter().map(|(round, row)| {
            let stakes = row.active.iter().map(|(v, s)| (*v, (s.epoch_min_stake, s.current_stake)));
            (round, (row.limit, stakes.collect()))
        });
        put(&mut out, rows.collect::<Vec<(u64, (Option<usize>, Stakes))>>());
        out
    }

    /// The map puts rows in order, so others are refused as not canonical.
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (period, (n_keep, current_round)) = take(input)?;
        let (anchor, limit) = take(input)?;
        let mut rows = BTreeMap::new();
        for (round, (limit, stakes)) in take::<Vec<(u64, (Option<usize>, Stakes))>>(input)? {
            let stake = |(validator, (epoch_min_stake, current_stake))| {
                (validator, ActiveValidatorStake { epoch_min_stake, current_stake })
            };
            rows.insert(round, StakeRow { limit, active: stakes.into_iter().map(stake).collect() });
        }
        let history = StakeHistory { rows: HistoryRows::Ring(rows.into_iter().collect()), anchor };
        Ok(Self { history, period, n_keep, current_round, limit, ..Default::default() })
    }

    /// Trailing ledger section for `row_validators` (`StakeRow + 0x30`) and
    /// `jailed_history` (`S + 0xed8`). All zero bytes for the default.
    pub(crate) fn encode_histories(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.jailed_period, self.jailed_n_keep));
        let row_validators: Vec<(u64, Vec<Address>)> = self
            .row_validators
            .iter()
            .map(|(&round, set)| (round, set.iter().copied().collect()))
            .collect();
        let jailed_history: Vec<(u64, Vec<Address>)> = self
            .jailed_history
            .iter()
            .map(|(&round, set)| (round, set.iter().copied().collect()))
            .collect();
        put(&mut out, (row_validators, jailed_history));
        out
    }

    pub(crate) fn decode_histories(&mut self, input: &mut &[u8]) -> Result<(), String> {
        let (jailed_period, jailed_n_keep) = take(input)?;
        let (row_validators, jailed_history): (Vec<(u64, Vec<Address>)>, Vec<(u64, Vec<Address>)>) =
            take(input)?;
        self.jailed_period = jailed_period;
        self.jailed_n_keep = jailed_n_keep;
        self.row_validators = row_validators
            .into_iter()
            .map(|(round, addrs)| (round, addrs.into_iter().collect()))
            .collect();
        self.jailed_history = jailed_history
            .into_iter()
            .map(|(round, addrs)| (round, addrs.into_iter().collect()))
            .collect();
        Ok(())
    }

    /// Has the rows `epoch` and `epoch + 1`, of which the first counts.
    #[cfg(test)]
    pub(crate) fn in_epoch(epoch: u64) -> Self {
        let rows = [epoch, epoch + 1].map(|round| (round, StakeRow::default()));
        let history = StakeHistory { rows: HistoryRows::Ring(rows.into()), anchor: epoch };
        Self { history, period: 1, n_keep: 2, current_round: epoch + 2, limit: None, ..Default::default() }
    }

    #[cfg(test)]
    pub(crate) fn sample() -> Self {
        let row = |limit, n| {
            let stake = ActiveValidatorStake { epoch_min_stake: n, current_stake: n + 1 };
            StakeRow { limit, active: [([n as u8; 20], stake)].into() }
        };
        let rows = [(160, row(None, 161)), (163, row(Some(164), 165))];
        Self {
            history: StakeHistory { rows: HistoryRows::Ring(rows.into()), anchor: 167 },
            period: 168,
            n_keep: 169,
            current_round: 170,
            limit: Some(171),
            row_validators: [
                (160, [[161; 20]].into()),
                (163, [[161; 20], [165; 20]].into()),
            ]
            .into(),
            jailed_history: [(160, [[172; 20]].into()), (167, BTreeSet::new())].into(),
            jailed_period: 173,
            jailed_n_keep: 174,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALIDATOR: Address = [9; 20];

    fn stakes(current_stake: u64) -> DelegationState {
        let stake = ActiveValidatorStake { epoch_min_stake: 0, current_stake };
        DelegationState { active_stakes: [(VALIDATOR, stake)].into(), ..Default::default() }
    }

    /// A block whose actions leave `stake`, and the epoch that they saw.
    fn block(
        epochs: &mut EpochTracker,
        validators: &mut ValidatorLifecycleState,
        round: u64,
        stake: u64,
    ) -> Option<u64> {
        epochs.begin_block(round);
        let epoch = epochs.epoch();
        epochs.end_block(validators, &stakes(stake));
        epoch
    }

    fn rounds(epochs: &EpochTracker) -> Vec<u64> {
        epochs.rows().into_iter().map(|(round, _)| round).collect()
    }

    #[test]
    fn a_row_is_due_after_each_period() {
        let mut epochs = EpochTracker { period: 10, n_keep: 2, limit: Some(3), ..Default::default() };
        epochs.history.anchor = 5;
        let mut none = ValidatorLifecycleState::default();
        // The first block has no row to read, and leaves the first one.
        assert_eq!(block(&mut epochs, &mut none, 5, 50), None);
        epochs.limit = Some(4);
        assert_eq!(block(&mut epochs, &mut none, 14, 51), Some(5));
        assert_eq!(rounds(&epochs), [5]);
        assert_eq!(block(&mut epochs, &mut none, 15, 52), Some(5));
        assert_eq!(rounds(&epochs), [5, 15]);
        let seen: Vec<_> = epochs.rows().iter().map(|(_, row)| (row.limit, row.active[&VALIDATOR].current_stake)).collect();
        assert_eq!(seen, [(Some(3), 50), (Some(4), 52)]);
        // Rounds can be skipped, and the next row counts from the last one.
        block(&mut epochs, &mut none, 40, 53);
        block(&mut epochs, &mut none, 49, 54);
        assert_eq!(rounds(&epochs), [15, 40]);
    }

    #[test]
    fn the_epoch_is_200_rounds_behind_after_2000() {
        let mut epochs = EpochTracker { period: 100, n_keep: 50, ..Default::default() };
        let mut none = ValidatorLifecycleState::default();
        let seen: Vec<_> = (0..=23).map(|n| block(&mut epochs, &mut none, n * 100, 0)).collect();
        assert_eq!((seen[0], seen[1], seen[19]), (None, Some(0), Some(0)));
        assert_eq!((seen[20], seen[23]), (Some(1800), Some(2100)));
    }

    #[test]
    fn a_retired_signer_is_forgotten_in_a_later_epoch() {
        let mut epochs = EpochTracker { period: 100, n_keep: 50, ..Default::default() };
        let signer = [6; 20];
        let mut validators = ValidatorLifecycleState {
            jailed_signers: [signer].into(),
            retired_signers: [signer].into(),
            retired_signer_owners: [(signer, VALIDATOR)].into(),
            retired_signer_rounds: [(signer, 1800)].into(),
            ..Default::default()
        };
        for round in (0..=2000).step_by(100) {
            block(&mut epochs, &mut validators, round, 0);
        }
        assert_eq!((epochs.epoch(), validators.retired_signers.len()), (Some(1800), 1));
        block(&mut epochs, &mut validators, 2100, 0);
        assert_eq!(validators, ValidatorLifecycleState::default());
    }

    #[test]
    fn a_state_without_a_period_stays_as_it_is() {
        let mut epochs = EpochTracker { n_keep: 2, ..Default::default() };
        assert_eq!(block(&mut epochs, &mut ValidatorLifecycleState::default(), 7, 1), None);
        // No stake row is captured; only the current round advances.
        assert!(epochs.rows().is_empty());
        assert_eq!(epochs.current_round, 7);
        assert!(EpochTracker::default().encode().iter().all(|&byte| byte == 0));
    }

    #[test]
    fn jailed_history_ticks_without_a_stake_period() {
        // `jailed_period` is independent of the stake `period`: with the
        // latter unset, end-of-block snapshots must still land at the
        // block's round, not overwrite one stale round.
        let mut epochs =
            EpochTracker { jailed_period: 10, jailed_n_keep: 4, ..Default::default() };
        let mut validators =
            ValidatorLifecycleState { jailed_signers: [VALIDATOR].into(), ..Default::default() };
        let members = BTreeSet::new();
        for round in [5, 14, 15] {
            epochs.begin_block(round);
            epochs.end_block_with_members(&mut validators, &stakes(1), &members);
        }
        let rounds: Vec<_> = epochs.jailed_history.keys().copied().collect();
        assert_eq!(rounds, [5, 15]);
        assert!(epochs.rows().is_empty());
    }

    #[test]
    fn a_state_without_jailed_rows_gets_that_of_the_hardfork() {
        let mut epochs = EpochTracker { jailed_history: BTreeMap::new(), ..EpochTracker::sample() };
        let (start, later) = (BTreeSet::from([VALIDATOR]), BTreeSet::from([[8; 20]]));
        epochs.fill_jailed_start(&start);
        assert_eq!(epochs.jailed_history, [(167, start.clone())].into());
        epochs.fill_jailed_start(&later);
        epochs.tick_jailed_history(167 + 173, &later);
        assert_eq!(epochs.jailed_history, [(167, start), (340, later)].into());

        let mut without_stakes = EpochTracker { jailed_period: 10, jailed_n_keep: 4, ..Default::default() };
        without_stakes.fill_jailed_start(&[VALIDATOR].into());
        assert!(without_stakes.jailed_history.is_empty());
    }

    #[test]
    fn rows_are_stored_in_order() {
        let mut epochs = EpochTracker::sample();
        let again = |bytes: &[u8]| EpochTracker::decode(&mut &bytes[..]).unwrap().encode();
        assert_eq!(again(&epochs.encode()), epochs.encode());
        let stored = EpochTracker::decode(&mut &epochs.encode()[..]).unwrap();
        let rows = |epochs: &EpochTracker| -> Vec<_> {
            epochs.rows().into_iter().map(|(round, row)| (round, row.limit, row.active.clone())).collect()
        };
        assert_eq!(rows(&stored), rows(&epochs));
        if let HistoryRows::Ring(rows) = &mut epochs.history.rows {
            rows.swap(0, 1);
        }
        assert_ne!(again(&epochs.encode()), epochs.encode());
    }
}
