#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeSet, VecDeque};

pub enum L1Set<T> {
    Small(VecDeque<T>),
    Large(BTreeSet<T>),
}

pub enum NoVoterA {}
pub enum NoVoterB {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VoterKeyA(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VoterKeyB(pub [u8; 32]);

pub struct VoterSetsA {
    pub a: L1Set<VoterKeyA>,
    pub b: L1Set<NoVoterA>,
}

pub struct VoterSetsB {
    pub a: L1Set<VoterKeyB>,
    pub b: L1Set<NoVoterB>,
}

pub struct VoteDecisionWithVal {
    pub voters: VoterSetsB,
    pub val: [u8; 32],
}

pub struct TrackerStub(pub u64);
pub struct Val32(pub [u8; 32]);
pub struct ValidatorsStub(pub u64);

pub type Address = [u8; 20];

/// Owns `driftsort_main` for `[u8; 20]` upstream so `BTreeSet::from_iter` reaches it via GOT,
/// matching node #115 `0x5345700` -> `0x64e4e08`.
pub fn sort_addresses(addresses: &mut Vec<Address>) {
    addresses.sort();
}
