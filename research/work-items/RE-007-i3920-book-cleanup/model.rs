// SPDX-License-Identifier: MIT
// #3920, Linux node #115. Compile-only adaptation of the empty book in
// RE-007-node115-i3920-pair-a and the iterator exercise in
// RE-001-node115-paired-level-maps. No captured code is linked or run.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;

#[cfg(not(append))]
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
#[cfg(append)]
mod jem;

use indexmap::IndexMap;
use l1_map::L1Map;
use std::collections::VecDeque;
use std::num::NonZeroU64;

// Level and Half follow RE-001-core-adapters-38ed080. Only empty maps
// are constructed. The element types do not follow from the stores alone.
pub struct Level {
    first: Option<usize>,
    last: Option<usize>,
    priority: L1Map<(u64, u32), usize>,
    #[cfg(not(short_queue))]
    queue: VecDeque<[u64; 4]>,
    #[cfg(short_queue)]
    queue: VecDeque<[u64; 3]>,
    zero: Option<usize>,
    summary: [u64; 2],
}

#[derive(Default)]
pub struct Half(L1Map<NonZeroU64, Level>);

#[derive(Default)]
struct Slab(Vec<Entry>, usize, usize);
#[cfg(not(spot))]
mod entries;
#[cfg(not(spot))]
use entries::*;

// The spot constructor only needs empty storage and the level drops.
// The full book destructor is tested in the PerpDex append profile.
#[cfg(spot)]
type Entry = Vec<u64>;
#[cfg(spot)]
type User = [u8; 20];
#[cfg(spot)]
type UserState = Vec<u64>;

pub struct Book {
    sides: [Half; 2],
    orders: IndexMap<u64, usize, ()>,
    #[cfg(not(spot))]
    tracker: IndexMap<User, UserCloidTracker>,
    #[cfg(spot)]
    tracker: IndexMap<[u64; 5], u64>,
    slab: Slab,
    asset: usize,
    users: L1Map<User, UserState>,
    price: NonZeroU64,
    total: u64,
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Level>() == 128);
    assert!(offset_of!(Level, queue) == 48);
    assert!(offset_of!(Level, priority) == 80);
    assert!(size_of::<((u64, u32), usize)>() == 24);
    assert!(size_of::<(NonZeroU64, Level)>() == 136);
    assert!(size_of::<Half>() == 32);
    assert!(size_of::<[Half; 2]>() == 64);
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

#[cfg(not(trees))]
#[cfg_attr(append, inline(always))]
#[cfg_attr(not(append), unsafe(no_mangle))]
#[cfg_attr(not(append), inline(never))]
pub fn book(asset: usize, price: NonZeroU64) -> Book {
    Book {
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

#[cfg(append)]
#[inline(never)]
pub fn grow_books(v: &mut Vec<Book>, b: Book) {
    v.push(b)
}

#[cfg(append)]
#[inline(never)]
pub fn collection_roots() {
    use std::hint::black_box;
    black_box(Vec::<User>::push as *const ());
    black_box(Vec::<Entry>::push as *const ());
    black_box(Vec::<u64>::push as *const ());
    black_box(Vec::<u8>::push as *const ());
    black_box(Vec::<User>::reserve as *const ());
    black_box(Vec::<Entry>::reserve as *const ());
    black_box(Vec::<Book>::reserve as *const ());
    black_box(Vec::<u64>::reserve as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    // Retain an over-aligned reserve path in finish_grow.
    black_box(Vec::<std::arch::x86_64::__m256i>::reserve as *const ());
}

// Preserve addresses of the cleanup entry points in the optimized objects.
#[cfg(not(any(trees, append)))]
#[unsafe(no_mangle)]
static PAIR: unsafe fn(*mut [Half; 2]) = std::ptr::drop_in_place;
#[cfg(not(any(trees, append)))]
#[unsafe(no_mangle)]
static ONE: unsafe fn(*mut Half) = std::ptr::drop_in_place;
#[cfg(not(any(trees, append)))]
#[unsafe(no_mangle)]
static INDEX: unsafe fn(*mut IndexMap<u64, usize, ()>) = std::ptr::drop_in_place;

#[cfg(spot)]
#[cfg(not(any(trees, append)))]
#[unsafe(no_mangle)]
pub fn push(v: &mut Vec<Book>, asset: usize, price: NonZeroU64) {
    v.push(book(asset, price));
}

#[cfg(not(append))]
fn main() {
    use std::{hint::black_box, ptr::drop_in_place};
    // Keep relevant monomorphizations visible. These function pointers
    // determine ThinLTO inlining and are never invoked by the probe.
    #[cfg(not(any(spot, trees)))]
    {
        use std::collections::BTreeMap;
        black_box(L1Map::<NonZeroU64, Level>::get as *const ());
        black_box(drop_in_place::<BTreeMap<(u64, u32), usize>> as *const ());
        black_box(book as fn(usize, NonZeroU64) -> Book);
    }
    #[cfg(any(spot, trees))]
    {
        use std::collections::btree_map::IntoIter;
        black_box(drop_in_place::<IntoIter<NonZeroU64, Level>> as *const ());
        black_box(IntoIter::<NonZeroU64, Level>::next as *const ());
        black_box(drop_in_place::<IntoIter<(u64, u32), usize>> as *const ());
        black_box(IntoIter::<(u64, u32), usize>::next as *const ());
        #[cfg(trees)]
        black_box(drop_in_place::<(NonZeroU64, Level)> as *const ());
        #[cfg(spot)]
        black_box(drop_in_place::<VecDeque<(NonZeroU64, Level)>> as *const ());
        #[cfg(spot)]
        black_box(push as fn(&mut Vec<Book>, usize, NonZeroU64));
    }
}
