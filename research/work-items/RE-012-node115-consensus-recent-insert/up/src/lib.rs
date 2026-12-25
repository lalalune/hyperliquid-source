//! Upstream crate (stands in for the node base crate): the node L1Map, and the VecDeque
//! instances whose grow the node calls through the GOT.
use std::collections::VecDeque;

pub fn push(q: &mut VecDeque<u64>, k: u64) {
    q.push_back(k)
}

pub fn push2(q: &mut VecDeque<([u8; 20], u64)>, k: ([u8; 20], u64)) {
    q.push_back(k)
}

pub mod l1_map;
