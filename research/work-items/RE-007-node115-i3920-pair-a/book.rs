// MIT. Constructor layout probe for #115. No target code or external calls run.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

use indexmap::IndexMap;
use l1_map::L1Map;
use std::collections::VecDeque;
use std::num::NonZeroU64;

// Level and Half follow RE-001-core-adapters-38ed080. Only empty maps
// are constructed. The element types do not follow from the stores alone.
struct Level {
    first: Option<usize>,
    last: Option<usize>,
    priority: L1Map<(u64, u32), usize>,
    queue: VecDeque<[u64; 4]>,
    zero: Option<usize>,
    summary: [u64; 2],
}

#[derive(Default)]
struct Half(L1Map<u64, Level>);

#[derive(Default)]
struct Slab(Vec<Vec<u64>>, usize, usize);

pub struct Book {
    sides: [Half; 2],
    orders: IndexMap<u64, usize, ()>,
    tracker: IndexMap<[u64; 5], u64>,
    slab: Slab,
    asset: usize,
    users: L1Map<[u8; 20], Vec<u64>>,
    price: NonZeroU64,
    total: u64,
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Book>() == 288);
    assert!(offset_of!(Book, orders) == 0);
    assert!(offset_of!(Book, tracker) == 56);
    assert!(offset_of!(Book, slab) == 128);
    assert!(offset_of!(Book, sides) == 168);
    assert!(offset_of!(Book, users) == 232);
    assert!(offset_of!(Book, price) == 264);
    assert!(offset_of!(Book, asset) == 272);
    assert!(offset_of!(Book, total) == 280);
};

#[unsafe(no_mangle)]
#[inline(never)]
pub fn book(asset: usize, price: NonZeroU64) -> Book {
    Book {
        #[cfg(aggregate_default)]
        sides: Default::default(),
        #[cfg(not(aggregate_default))]
        sides: [Half::default(), Half::default()],
        orders: IndexMap::with_hasher(()),
        tracker: IndexMap::new(),
        slab: Slab::default(),
        asset,
        users: L1Map::new(),
        price,
        total: 0,
    }
}

// Keep the distinct cleanup entry points and an append user for code generation.
#[unsafe(no_mangle)]
static PAIR: unsafe fn(*mut [Half; 2]) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static ONE: unsafe fn(*mut Half) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static INDEX: unsafe fn(*mut IndexMap<u64, usize, ()>) = std::ptr::drop_in_place;

#[unsafe(no_mangle)]
pub fn push(v: &mut Vec<Book>, asset: usize, price: NonZeroU64) {
    v.push(book(asset, price));
}

fn main() {
    std::hint::black_box(push as fn(&mut Vec<Book>, usize, NonZeroU64));
}
