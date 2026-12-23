// SPDX-License-Identifier: MIT
//! Node #115 book construction at 0x38cca40 and 0x23e6390.
//! Layout projection for the accepted registration path only.
#![allow(dead_code)]

use indexmap::IndexMap;
use std::collections::VecDeque;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::num::NonZeroU64;

#[cfg(not(test))]
mod jem;
mod l1_map;
use l1_map::L1Map;

// 128-byte Level projection from RE-001-core-adapters-38ed080.
struct Level {
    first: Option<usize>,
    last: Option<usize>,
    priority: L1Map<(u64, u32), usize>,
    queue: VecDeque<[u64; 4]>,
    zero: Option<usize>,
    summary: [u64; 2],
}
struct Half(L1Map<u64, Level>);

// Only empty instances are observed. The concrete slab entries, value types
// and choice of zero-sized hasher are stand-ins, not inferred payload formats.
struct Slab(Vec<u64>, usize, usize);
type OrderIndex = IndexMap<u64, usize, BuildHasherDefault<DefaultHasher>>;
type Tracker = IndexMap<[u8; 20], OrderIndex>;

pub struct Book {
    sides: [Half; 2],
    index: OrderIndex,
    tracker: Tracker,
    orders: Slab,
    asset: usize,
    users: L1Map<[u8; 20], Vec<u64>>,
    last_price: NonZeroU64,
    total: usize,
}

// RDI is the output, RSI the asset, RDX the accepted nonzero price.
// No validation of an untrusted price or asset happens inside this body.
#[unsafe(no_mangle)]
pub fn book(asset: usize, last_price: NonZeroU64) -> Book {
    Book {
        sides: [Half(L1Map::new()), Half(L1Map::new())],
        index: OrderIndex::default(),
        tracker: Tracker::new(),
        orders: Slab(Vec::new(), 0, 0),
        asset,
        users: L1Map::new(),
        last_price,
        total: 0,
    }
}

// Retain the three destructors as separately inspectable functions.
#[unsafe(no_mangle)]
static PAIR: unsafe fn(*mut [Half; 2]) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static ONE: unsafe fn(*mut Half) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static INDEX: unsafe fn(*mut OrderIndex) = std::ptr::drop_in_place;

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Book>() == 0x120);
    assert!(size_of::<Level>() == 128);
    assert!(offset_of!(Book, index) == 0);
    assert!(offset_of!(Book, tracker) == 0x38);
    assert!(offset_of!(Book, orders) == 0x80);
    assert!(offset_of!(Book, sides) == 0xa8);
    assert!(offset_of!(Book, users) == 0xe8);
    assert!(offset_of!(Book, last_price) == 0x108);
    assert!(offset_of!(Book, asset) == 0x110);
    assert!(offset_of!(Book, total) == 0x118);
};

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_price_and_asset_land_in_different_lanes() {
        for (asset, price) in [(0, 1), (10000, 10002), (20001, 0x7fff_ffff_ffff_fffe)] {
            let row = book(asset, NonZeroU64::new(price).unwrap());
            assert_eq!((row.last_price.get(), row.asset, row.total), (price, asset, 0));
            assert!(row.index.is_empty() && row.tracker.is_empty());
            assert!(row.orders.0.is_empty());
            assert_eq!((row.orders.1, row.orders.2), (0, 0));
            assert!(row.users.is_empty() && !row.users.is_large());
            for side in row.sides {
                assert!(side.0.is_empty() && !side.0.is_large());
            }
        }
    }

    #[test]
    fn new_book_does_not_reuse_previous_index_or_user_storage() {
        let mut first = book(10000, NonZeroU64::new(10).unwrap());
        first.index.insert(9, 12);
        first.users.insert([7; 20], vec![1, 2]);
        let second = book(20000, NonZeroU64::new(20).unwrap());
        assert!(second.index.is_empty() && second.users.is_empty());
        assert_eq!(first.index.get(&9), Some(&12));
        assert_eq!(first.users.get(&[7; 20]).unwrap(), &[1, 2]);
    }
}
