//! 0x3cd9ee0: 32-byte hash to governance proposal (types of RE-001-event-promote-388ce10).
//! The types are layout stand-ins.
#![allow(dead_code)]
#[path = "../../shared/borrow/mod.rs"]
mod l1_map;
use l1_map::L1Map;
use std::num::NonZeroI32;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
pub enum Choice { Yes, No, Abstain }
pub enum Category { Constitutional, Electoral, Ecosystem, Accelerated }
pub struct Vote(pub Choice, pub u64);
pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: (NonZeroI32, u32, u32),
    pub votes: L1Map<User, Vote>,
    pub proposer: User,
    pub quorum: u64,
    pub category: Category,
}
type Key = Hash;
type Value = Proposal;

// Private to the unit of `insert`: the callers are methods of the same map type, and no address of `insert` is taken.
impl L1Map<Key, Value> {
    #[inline(never)]
    pub fn put_a(&mut self, k: Key, v: Value) {
        self.insert(k, v);
    }
    #[inline(never)]
    pub fn put_b(&mut self, k: Key, v: Value) {
        self.insert(k, v);
    }
}
pub fn keep() {
    std::hint::black_box((L1Map::<Key, Value>::put_a as *const (), L1Map::<Key, Value>::put_b as *const ()));
}
