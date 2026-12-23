//! Upstream crate for the probe: instantiates VecDeque<u64>::grow outside the bin crate.
use std::collections::VecDeque;

pub fn push(q: &mut VecDeque<u64>, k: u64) {
    q.push_back(k)
}
