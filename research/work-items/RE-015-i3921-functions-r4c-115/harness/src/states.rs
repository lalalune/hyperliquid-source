//! Open governance votes with their voters.
use maps::{Address, Map as L1Map};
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

/// The voted action. Its real variants are not modeled: only the size and the separate clone and release matter here.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    Text(String),
    Named(String, Address),
    Set(BTreeSet<Address>),
    Listing(String, String, Vec<u64>, [u64; 13]),
    Number(u64),
}

impl Clone for Action {
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            Action::Text(a) => Action::Text(a.clone()),
            Action::Named(a, b) => Action::Named(a.clone(), *b),
            Action::Set(a) => Action::Set(a.clone()),
            Action::Listing(a, b, c, d) => Action::Listing(a.clone(), b.clone(), c.clone(), *d),
            Action::Number(a) => Action::Number(*a),
        }
    }
}

pub struct VoteOut {
    pub action: Action,
    pub voters: Option<BTreeSet<Address>>,
    pub expire_time: u64,
    pub passed: bool,
}

impl VoteState {
    #[inline(never)]
    pub fn voters(&self) -> Option<BTreeSet<Address>> {
        let users: BTreeSet<Address> = self.rounds.get(&Yes)?.tallies.get(&Yes)?.voters.iter().map(|(user, _)| *user).collect();
        Some(users)
    }
}

#[inline(always)]
pub fn rows(votes: &L1Map<Action, VoteState>) -> impl Iterator<Item = VoteOut> + '_ {
    votes.iter().map(|(action, state)| VoteOut {
        expire_time: maps::millis(&state.expires),
        action: action.clone(),
        voters: state.voters(),
        passed: state.passed,
    })
}
#[inline(never)]
pub fn open(votes: &L1Map<Action, VoteState>) -> Vec<VoteOut> {
    rows(votes).collect()
}

/// Other users of the action and of the vote iterator; the node has many. Context only, not node code.
pub fn proposal(action: &Action) -> Box<Action> {
    Box::new(action.clone())
}

pub fn passed(votes: &L1Map<Action, VoteState>) -> u64 {
    let mut n = 0;
    for (_, state) in votes.iter() {
        n += state.passed as u64;
    }
    n
}
