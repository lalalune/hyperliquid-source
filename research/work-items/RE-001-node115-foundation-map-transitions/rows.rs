#![cfg_attr(control, allow(dead_code))]
// Compile-only layout witnesses for the two representations of L1Map.
use std::collections::{BTreeMap, VecDeque};
pub type Key = [u8; 20];

#[repr(C)]
pub struct Status(pub [u32; 3], pub bool, pub [u8; 23]);

#[repr(C)]
pub struct Subscriber(pub up::Sender, pub [u8; 8]);

pub fn status(rows: VecDeque<(Key, Status)>) -> BTreeMap<Key, Status> {
    rows.into_iter().collect()
}
pub fn subscribers(rows: VecDeque<(Key, Subscriber)>) -> BTreeMap<Key, Subscriber> {
    rows.into_iter().collect()
}
