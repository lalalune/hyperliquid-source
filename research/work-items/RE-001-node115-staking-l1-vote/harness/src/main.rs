// SPDX-License-Identifier: MIT
//! Clean-room model of the vote step of the validator L1 vote tracker, node #115 0x3691520. All names are ours.
use l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;

pub mod action;
#[cfg(not(test))]
mod jem;
mod l1_entry;
pub mod l1_map;
pub mod signatures;
pub mod staking;
pub mod tracker;

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: jem::Jem = jem::Jem;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);

/// The 112-byte error enum of the node. The tags in use were read from the code. The variants below 16 are stand-ins:
/// they give the drop function enough arms to stay a call.
#[allow(dead_code)]
#[repr(u16)]
pub enum Status {
    Wide([u128; 6]) = 0,
    Names(Vec<String>) = 7,
    Text(String) = 8,
    Tree(BTreeMap<u64, String>) = 9,
    Boxed(Box<dyn std::error::Error>) = 10,
    Pair(String, Vec<u64>) = 11,
    Nested(Option<Vec<Vec<u8>>>) = 12,
    TooManyVotes = 0x38,
    NoValidator = 0x98,
    Last = 0x1a1,
}

fn main() {
    black_box(tracker::VoteTracker::vote as fn(_, _, _, _, _, _) -> _);
}
