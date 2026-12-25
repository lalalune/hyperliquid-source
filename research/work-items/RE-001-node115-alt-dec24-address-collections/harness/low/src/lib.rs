//! Rows of a map that belong to a set of addresses and have a low first number.
mod map;
use map::L1Map;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Entry {
    pub level: i64,
    pub b: u64,
    pub c: u64,
}
#[repr(C)]
pub struct State {
    pub other: [u64; 37],
    pub entries: L1Map<Address, Entry>,
}
impl State {
    /// The entries of these addresses whose level is at most 100.
    pub fn low(&self, set: &BTreeSet<Address>) -> Vec<(Address, Entry)> {
        set.iter().filter_map(|&a| self.entries.get(&a).filter(|e| e.level <= 100).map(|e| (a, *e))).collect()
    }
}
