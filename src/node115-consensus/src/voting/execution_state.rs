//! The execution-state arm `0x2e09c52..0x2e0e37e` of node #115's event handler: what the execution
//! layer reports about validators and broadcasters, and how the consensus state takes it over
//! (RE-008-node115-consensus-validator-history-trace).
//!
//! 1. The jail rows (`0x5acfd40`) and the stake rows (`0x5ad0110`) join the two histories. The
//!    first row of a round stays; then the oldest rows go until 30 are left.
//! 2. The execution round is raised (`0x2e09ccf`).
//! 3. Another broadcaster policy (`0x57bbd90`) sorts the batches of the first map again
//!    (`0x2e1f9b0`).
//! 4. A heartbeat may be due ([`HeartbeatStep`]). Its status report is outside this module.
//! 5. The record replaces the last one (`state+0x8d8`). No commit, vote, proposal or sweep follows.
//!
//! The commit compares the histories at its old and new committed round ([`ValidatorHistory::joined`]).

use std::collections::{BTreeMap, BTreeSet};

use super::HotStuffVoteState;
use crate::nested_certificate::{
    history::{Rounds, StakeHistory},
    stake::{StakeMap, StakeSet},
};
use crate::proposer::{ProposerError, history::query_round, select_proposer};
use crate::round_progression::Address;

/// `cmp $0x1f` at `0x5acffed` and `0x5ad053e`: a history longer than this loses its oldest rows.
pub const HISTORY_ROWS: usize = 30;
/// `0x2e0aa6e`: a highest QC this many rounds above the reported round suppresses the heartbeat.
pub const HEARTBEAT_LAG: u64 = 1_000;

/// The operands of the broadcaster check `0x57bbfd0` (state `+0x300..+0x339`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BroadcasterPolicy {
    pub allowed: BTreeSet<Address>,
    pub restricted: BTreeSet<Address>,
    /// `None`: the byte after the word is set. The target compares the word even then; a record
    /// that differs in it alone still sorts the batches again, with the same result.
    pub fast_path: Option<u64>,
}

/// The fields of the 0xb0-byte record that the handler reads. `+0x30..+0x50` and `+0x98..+0xb0`
/// are only stored.
#[derive(Clone, Debug)]
pub struct ExecutionState {
    /// `+0x90`.
    pub round: u64,
    /// `+0x0`: rows of 0x20 bytes.
    pub jailed: Vec<(u64, BTreeSet<Address>)>,
    /// `+0x18`: rows of 0x40 bytes.
    pub stakes: Vec<(u64, StakeSet)>,
    /// `+0x50`.
    pub broadcasters: BroadcasterPolicy,
}

/// The state at `+0x788`: which validators have stake or are jailed from which round on.
#[derive(Clone, Debug)]
pub struct ValidatorHistory {
    /// Rows `+0x788`, base `+0x7a8`, execution round `+0x7e8`, warnings `+0x7f0`.
    pub stakes: StakeHistory,
    /// Rows `+0x7b0`.
    pub jailed: BTreeMap<u64, BTreeSet<Address>>,
    /// `+0x7d0`.
    pub jailed_base: u64,
}

fn merge<T: Clone>(rows: &mut BTreeMap<u64, T>, new: &[(u64, T)]) {
    for (round, row) in new {
        rows.entry(*round).or_insert_with(|| row.clone());
    }
    while rows.len() > HISTORY_ROWS {
        rows.pop_first();
    }
}

fn signers(stakes: &StakeMap) -> Box<dyn Iterator<Item = Address> + '_> {
    match stakes {
        StakeMap::Tree(rows) => Box::new(rows.keys().copied()),
        StakeMap::Ring { rows, head, len } => {
            Box::new((0..*len).map(move |i| rows[(head + i) % rows.len()].key))
        }
    }
}

impl ValidatorHistory {
    pub fn new(
        stakes: BTreeMap<u64, StakeSet>,
        jailed: BTreeMap<u64, BTreeSet<Address>>,
        base: u64,
    ) -> Self {
        Self {
            stakes: StakeHistory::new(Rounds::Tree(stakes), base, 0, 0),
            jailed,
            jailed_base: base,
        }
    }

    /// `0x595c3a0`. `None` is its error 0x28.
    pub fn jailed_at(&self, round: u64) -> Option<&BTreeSet<Address>> {
        let query = query_round(self.jailed_base, round);
        self.jailed.range(..=query).next_back().map(|(_, row)| row)
    }

    /// `0x595cb30`: the staked validators outside jail take turns by stake. `round` is the round to
    /// propose, `history_round` selects the rows, `members` is the third set (`+0x7f8`).
    pub fn proposer(
        &self,
        members: &[Address],
        round: u64,
        history_round: u64,
    ) -> Result<Address, ProposerError> {
        let missing = ProposerError::MissingHistory;
        let jailed = self.jailed_at(history_round).ok_or(missing)?;
        let stakes = self.stakes.lookup(history_round).ok_or(missing)?;
        let rows: Vec<(Address, u64)> = match &stakes.stakes {
            StakeMap::Tree(rows) => rows.iter().map(|(key, stake)| (*key, *stake)).collect(),
            StakeMap::Ring { rows, head, len } => (0..*len)
                .map(|i| &rows[(head + i) % rows.len()])
                .map(|row| (row.key, row.weight))
                .collect(),
        };
        let jailed: Vec<Address> = jailed.iter().copied().collect();
        select_proposer(&jailed, members, &rows, round)
    }

    fn receive(&mut self, state: &ExecutionState) {
        merge(&mut self.jailed, &state.jailed);
        if let Rounds::Ring { rows, head, len } = &self.stakes.rounds {
            let row = |i: usize| rows[(head + i) % rows.len()].clone();
            self.stakes.rounds = Rounds::tree((0..*len).map(row));
        }
        if let Rounds::Tree(rows) = &mut self.stakes.rounds {
            merge(rows, &state.stakes);
        }
        self.stakes.execution = self.stakes.execution.max(state.round);
    }

    /// `0x2e16677..0x2e17ee8`: the validators who leave jail or enter the stake set when the
    /// committed round moves from `old` to `new`. Nobody if one of the four rows is missing.
    pub fn joined(&self, old: u64, new: u64) -> BTreeSet<Address> {
        let rows = || {
            let mut joined = &*self.jailed_at(old)? - self.jailed_at(new)?;
            let (before, after) = (self.stakes.lookup(old)?, self.stakes.lookup(new)?);
            joined.extend(signers(&after.stakes).filter(|key| !before.stakes.contains(key)));
            Some(joined)
        };
        rows().unwrap_or_default()
    }
}

/// `0x2e09d0c..0x2e0adb6`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatStep {
    /// The last heartbeat fell into the same ten rounds.
    SameTen,
    /// No stake row for the reported round, or this node is not in it.
    NotStaked,
    /// "Not sending heartbeat because execution round is far behind qc".
    FarBehind,
    /// The round is noted and the status report starts.
    Due,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionReport {
    pub policy_changed: bool,
    pub heartbeat: HeartbeatStep,
}

impl HotStuffVoteState {
    pub(super) fn receive_execution_state(
        &mut self,
        validators: &mut ValidatorHistory,
        last_heartbeat: &mut Option<u64>,
        self_address: &Address,
        state: &ExecutionState,
    ) -> ExecutionReport {
        validators.receive(state);
        let policy = &state.broadcasters;
        let policy_changed = self.allowed_broadcasters != policy.allowed
            || self.restricted_broadcasters != policy.restricted
            || self.broadcaster_fast_path != policy.fast_path;
        if policy_changed {
            self.allowed_broadcasters.clone_from(&policy.allowed);
            self.restricted_broadcasters.clone_from(&policy.restricted);
            self.broadcaster_fast_path = policy.fast_path;
            self.reclassify_batches();
            self.retain_carried_second_map();
        }
        let round = state.round;
        let staked = || {
            let row = validators.stakes.lookup(round);
            row.is_some_and(|row| row.stakes.contains(self_address))
        };
        let highest = self.highest_qc.as_ref().map_or(0, |qc| qc.summary().round);
        let heartbeat = if last_heartbeat.is_some_and(|last| last / 10 == round / 10) {
            HeartbeatStep::SameTen
        } else if !staked() {
            HeartbeatStep::NotStaked
        } else if highest > round.saturating_add(HEARTBEAT_LAG) {
            HeartbeatStep::FarBehind
        } else {
            *last_heartbeat = Some(round);
            HeartbeatStep::Due
        };
        ExecutionReport {
            policy_changed,
            heartbeat,
        }
    }
}
