//! Bounded history of address sets.
use crate::l1_map::L1Map;
use std::collections::BTreeSet;
type Addrs = BTreeSet<[u8; 20]>;
/// Address sets by time, the current set, and the number of sets to keep.
pub struct Seen { rows: L1Map<u64, Addrs>, w: [u64; 2], now: Addrs, cap: usize }
impl Seen {
    #[inline(never)]
    pub fn note(&mut self, at: u64) {
        self.rows.insert(at, self.now.clone());
        while self.rows.len() > self.cap { self.rows.pop_first(); }
    }
}
#[inline(never)]
pub fn list(s: Addrs) -> Vec<[u8; 20]> { s.into_iter().collect() }
#[inline(never)]
pub fn first(m: &mut L1Map<u64, Addrs>) -> Option<(u64, Addrs)> { m.pop_first() }
#[inline(never)]
pub fn put(m: &mut L1Map<u64, Addrs>, k: u64, v: Addrs) -> Option<Addrs> { m.insert(k, v) }
