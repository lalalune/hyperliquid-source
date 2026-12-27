//! 0x2357a10: asset and oracle price for each perp of a dex, collected for a sorted map.
#[cfg(not(test))]
mod jem;

use callee::{Decimal, Dex, Oracle};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Sorted rows: a ring while small, a tree when large.
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// The caller of the collector. Stand-in for `0x2cfd3b0`: only the call of `collect` is node code.
impl<K: Ord, V> FromIterator<(K, V)> for Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut rows: Vec<(K, V)> = iter.into_iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.len() > 64 {
            Map::Tree(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Map::Ring(ring)
        }
    }
}

#[inline(never)]
pub fn prices(oracle: &Oracle, dex: &Dex) -> Map<u64, Decimal> {
    dex.assets().filter_map(|asset| Some((asset, oracle.price(dex, asset)?))).collect()
}

/// Other users of vectors, a ring and sorting. No node code: they stand for the rest of a large crate, keep the
/// growth function general and decide which generic functions share a codegen unit.
pub mod fill {
    use std::collections::VecDeque;

    #[inline(never)]
    pub fn ring(values: &[u64]) -> VecDeque<[u64; 5]> {
        let mut ring = VecDeque::new();
        for value in values {
            ring.push_back([*value; 5]);
            if value % 3 == 0 {
                ring.pop_front();
            }
        }
        ring.make_contiguous().sort();
        ring
    }
}
pub mod other {
    #[inline(never)]
    pub fn grow(bytes: &mut Vec<u8>, words: &mut Vec<u32>, more: usize) {
        bytes.reserve(more);
        words.reserve(more);
    }
}

pub fn keep() -> usize {
    black_box(other::grow as *const () as usize) ^ black_box(fill::ring as *const () as usize) ^ black_box(prices as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callee::{Perp, Row};

    fn run(id: u64, prices: &[u64], decimals: &[u8]) -> Vec<(u64, u32)> {
        let perp = |d: &u8| Perp { words: [0; 3], bytes: [0; 5], size_decimals: *d, pad: [0; 2] };
        let dex = Dex { perps: decimals.iter().map(perp).collect(), between: [0; 7], id };
        let oracle = Oracle { rows: prices.iter().map(|price| Row([*price; 12])).collect() };
        match super::prices(&oracle, &dex) {
            Map::Ring(rows) => rows.into_iter().map(|(asset, price)| (asset, price.lo)).collect(),
            Map::Tree(rows) => rows.into_iter().map(|(asset, price)| (asset, price.lo)).collect(),
        }
    }
    #[test]
    fn scaled_by_six_minus_size_decimals() {
        assert_eq!(run(3, &[120_000, 7, 5_000_000], &[2, 6, 0]), [(30_000, 12), (30_001, 7), (30_002, 5)]);
        assert_eq!(run(0, &[], &[]), []);
    }
    #[test]
    fn prices_that_do_not_convert_are_left_out() {
        assert_eq!(run(0, &[u64::MAX, 4, u64::MAX, 6], &[6; 4]), [(1, 4), (3, 6)]);
        assert_eq!(run(0, &[u64::MAX; 3], &[6; 3]), []);
    }
    #[test]
    fn many_rows_give_a_tree() {
        assert_eq!(run(1, &[1; 70], &[6; 70]).len(), 70);
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn a_missing_oracle_row() {
        run(0, &[1], &[0, 0]);
    }
}
