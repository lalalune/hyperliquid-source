#![allow(dead_code)]
//! Upstream types of the exchange state used by the history recorder.
use node115_base::time::Sample;
use std::collections::VecDeque;

/// 32-byte leg: 16 + 8 + 4 bytes (stand-in field types).
#[derive(Clone)]
pub struct Leg {
    pub a: [u64; 2],
    pub b: u64,
    pub c: u32,
}

/// 96-byte row of three legs.
#[derive(Clone)]
pub struct Snap(pub [Leg; 3]);

/// One history entry: time and a copy of the rows (40 B).
#[repr(C)]
pub struct Hist {
    pub time: Sample,
    pub snaps: Vec<Snap>,
}

/// Appends to the history; ThinLTO imports it into the recorder.
pub fn push_hist(history: &mut VecDeque<Hist>, h: Hist) {
    history.push_back(h);
}
