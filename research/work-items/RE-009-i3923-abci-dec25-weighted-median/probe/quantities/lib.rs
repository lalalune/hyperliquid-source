//! Ordered price and stake. The sort lives in this crate, as in the node.
use std::cmp::Ordering;

/// A price with a total order over its bits.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Price(pub f64);

impl Price {
    #[inline]
    fn key(&self) -> u64 {
        let bits = self.0.to_bits();
        if bits >> 63 != 0 { !bits } else { bits | 1 << 63 }
    }
}
impl PartialEq for Price {
    fn eq(&self, other: &Self) -> bool { self.key() == other.key() }
}
impl Eq for Price {}
impl PartialOrd for Price {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}
impl Ord for Price {
    fn cmp(&self, other: &Self) -> Ordering { self.key().cmp(&other.key()) }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stake(pub u64);

pub fn sort_rows(rows: &mut Vec<(Price, Stake)>) {
    rows.sort()
}
