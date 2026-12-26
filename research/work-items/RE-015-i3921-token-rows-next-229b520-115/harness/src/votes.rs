//! Open governance votes with their voters.
use crate::{Address, l1_map::L1Map};
use chrono::NaiveDateTime;
use std::collections::BTreeSet;

/// The only kind of vote that is counted here.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Yes;

#[repr(C)]
pub struct Tally {
    pub voters: L1Map<Address, ()>,
    pub weights: [u64; 4],
}

#[repr(C)]
pub struct Round {
    pub tallies: L1Map<Yes, Tally>,
    pub total: u64,
}

#[repr(C)]
pub struct VoteState {
    pub before: [u64; 3],
    pub rounds: L1Map<Yes, Round>,
    pub after: [u64; 7],
    pub expires: NaiveDateTime,
    pub passed: bool,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    A(String, [u64; 19]),
    B(String, String),
    C(Vec<u64>),
}

pub struct VoteOut {
    pub voters: Option<BTreeSet<Address>>,
    pub action: Action,
    pub expire_time: u64,
    pub passed: bool,
}

impl VoteState {
    #[inline(never)]
    pub fn voters(&self) -> Option<BTreeSet<Address>> {
        self.rounds
            .get(&Yes)
            .and_then(|round| round.tallies.get(&Yes))
            .map(|tally| tally.voters.iter().map(|(user, _)| *user).collect())
    }
}

pub fn open(votes: &L1Map<Action, VoteState>) -> Vec<VoteOut> {
    votes
        .iter()
        .map(|(action, state)| VoteOut {
            expire_time: state.expires.and_utc().timestamp_millis().max(0) as u64,
            action: action.clone(),
            voters: state.voters(),
            passed: state.passed,
        })
        .collect()
}
