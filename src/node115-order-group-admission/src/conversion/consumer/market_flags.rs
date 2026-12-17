//! Spot state relative to the first argument of #115 0x3c11a70.
//! These are owned Rust projections, never views cast from node memory.
use std::collections::{BTreeMap, VecDeque};

pub enum Flags {
    /// Sorted by unique quote token, in logical deque order.
    Ring(VecDeque<(u64, u8)>),
    Tree(BTreeMap<u64, u8>),
}

#[repr(C)]
pub struct MarketFlags {
    pub prefix: [u64; 2],
    pub markets: Vec<[u64; 4]>,
    pub gap: [u64; 90],
    pub flags: Flags,
}

#[inline(never)]
fn locate(rows: &VecDeque<(u64, u8)>, key: &u64) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}

impl MarketFlags {
    /// The caller must use the same snapshot as scale_first. An invalid
    /// market is a bounds failure, distinct from a missing quote key.
    #[inline(never)]
    pub fn flag(&self, market: usize) -> u8 {
        let key = self.markets[market][1];
        match &self.flags {
            Flags::Ring(rows) => locate(rows, &key)
                .ok()
                .and_then(|index| rows.get(index))
                .map(|row| row.1),
            Flags::Tree(rows) => rows.get(&key).copied(),
        }
        .unwrap_or(1)
    }
}
