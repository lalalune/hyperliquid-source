//! The stakes of earlier rounds, `EpochTracker` in #115.
//!
//! An epoch is the round of a stored row. The stake that counts for a user is
//! the least of the epoch, so `tokenDelegate` needs to know which one it is in.
//! The rules are those of `node115_staking::snapshot`.

use std::collections::BTreeMap;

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
}

impl Default for EpochTracker {
    fn default() -> Self {
        let history = StakeHistory { rows: HistoryRows::Ring(Default::default()), anchor: 0 };
        Self { history, period: 0, n_keep: 0, current_round: 0, limit: None }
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
        if self.is_set() {
            self.current_round = round;
        }
    }

    /// The first round of a hardfork is the epoch that counts, whatever the
    /// period is (`0x2addbaf..0x2addbc0`).
    pub(crate) fn begin_hardfork(&mut self, round: u64, live: &DelegationState) {
        self.history.anchor = round;
        if self.is_set() {
            self.history.capture(round, self.limit, live, self.n_keep);
        }
    }

    /// `0x3c3fc34`, in the staking work at the end of a block. Adds a row when
    /// one is due, and forgets signers that were retired before the epoch.
    pub(crate) fn end_block(&mut self, validators: &mut ValidatorLifecycleState, live: &DelegationState) {
        if self.is_set() {
            let policy = HistoryPolicy { interval: self.period, capacity: self.n_keep };
            let round = self.current_round;
            self.history.tick_retirements(validators, policy, round, round, self.limit, live);
        }
    }

    pub(crate) fn rows(&self) -> Vec<(u64, &StakeRow)> {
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
        Ok(Self { history, period, n_keep, current_round, limit })
    }

    /// Has the rows `epoch` and `epoch + 1`, of which the first counts.
    #[cfg(test)]
    pub(crate) fn in_epoch(epoch: u64) -> Self {
        let rows = [epoch, epoch + 1].map(|round| (round, StakeRow::default()));
        let history = StakeHistory { rows: HistoryRows::Ring(rows.into()), anchor: epoch };
        Self { history, period: 1, n_keep: 2, current_round: epoch + 2, limit: None }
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
        let before = epochs.encode();
        assert_eq!(block(&mut epochs, &mut ValidatorLifecycleState::default(), 7, 1), None);
        assert_eq!(epochs.encode(), before);
        assert!(EpochTracker::default().encode().iter().all(|&byte| byte == 0));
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
