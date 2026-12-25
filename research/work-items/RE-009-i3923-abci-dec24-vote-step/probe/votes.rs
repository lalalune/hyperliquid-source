//! The signatures collected for one L1 vote.
use crate::{outside::votes_ready, rounds::names, vote::Address, Map, Time};
use std::collections::BTreeSet;

#[repr(C)]
pub struct Votes { rounds: VoteRounds, stakes: VoteStakes, pub expiry: Time, pub done: bool }

/// The single, unnamed round of one vote.
pub struct VoteRounds([u64; 9]);
pub struct VoteStakes([u64; 5]);
pub struct Signers(Map<Address, ()>);

impl Votes {
    pub fn becomes_ready(&mut self, time: &Time, validators: &&BTreeSet<Address>) -> bool {
        if self.done || *time > self.expiry {
            return false;
        }
        let ready = names(votes_ready(&mut self.rounds, &self.stakes, validators));
        if ready.is_empty() {
            return false;
        }
        self.done = true;
        true
    }
}
