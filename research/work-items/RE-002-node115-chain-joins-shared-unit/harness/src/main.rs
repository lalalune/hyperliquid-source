//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use d1_base::*;
use rayon::iter::plumbing::{Consumer, Folder, Reducer, UnindexedConsumer};
use rayon::prelude::*;
use std::collections::{BTreeSet, LinkedList};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 88 bytes with two table lengths at +0x38 and +0x50
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Account {
    w: [u64; 11],
}
impl Account {
    pub fn is_empty(&self) -> bool {
        self.w[10] == 0 && self.w[7] == 0
    }
}
#[inline(never)]
pub fn prune(map: &Map<User, Account>) -> Vec<User> {
    let pred = |(u, v): (&User, &Account)| if v.is_empty() { Some(*u) } else { None };
    match map {
        Map::Short(v) => v.par_iter().map(|(a, x)| (a, x)).filter_map(pred).collect(),
        Map::Tree(v) => v.par_iter().filter_map(pred).collect(),
    }
}
#[inline(never)]
pub fn prune_set(map: &Map<User, Account>, set: &mut BTreeSet<User>) {
    let pred = |(u, v): (&User, &Account)| if v.is_empty() { Some(*u) } else { None };
    match map {
        Map::Short(v) => set.par_extend(v.par_iter().map(|(a, x)| (a, x)).filter_map(pred)),
        Map::Tree(v) => set.par_extend(v.par_iter().filter_map(pred)),
    }
}

/// Fillers. A unit's size is the sum of its items, and rustc merges into the N-th largest unit the smaller unit that shares most inlined
/// items with it. A `weight` that two modules share therefore joins them, a private one keeps a module apart.
///
/// alloc::collections::linked_list gets a unit of its own.
trait Weigh {
    fn weigh(&self, x: u64) -> u64;
}
impl Weigh for LinkedList<u8> {
    #[inline(never)]
    fn weigh(&self, x: u64) -> u64 {
        weight::<4>(weight::<3>(x))
    }
}
#[inline(never)]
fn long_list(x: u64, l: &LinkedList<u8>) -> u64 {
    l.weigh(x)
}
/// rayon::vec, rayon_core::job, rayon_core::registry and rayon::iter::plumbing share one unit (`weight::<2>`).
impl Weigh for rayon::vec::IntoIter<u8> {
    #[inline(never)]
    fn weigh(&self, x: u64) -> u64 {
        weight::<2>(x)
    }
}
#[inline(never)]
fn long_vec(x: u64, i: &rayon::vec::IntoIter<u8>) -> u64 {
    i.weigh(x)
}
#[inline(never)]
fn long_join(a: u64) -> (u64, ()) {
    rayon::join(move || weight::<2>(a), || ())
}
/// A consumer with a long `#[inline]` folder constructor: `bridge_producer_consumer::helper` calls it.
struct LongFolder(u64);
struct Nothing;
impl Reducer<()> for Nothing {
    fn reduce(self, _: (), _: ()) {}
}
impl<T> Consumer<T> for LongFolder {
    type Folder = Self;
    type Reducer = Nothing;
    type Result = ();
    #[inline]
    fn split_at(self, _: usize) -> (Self, Self, Nothing) {
        (LongFolder(self.0), self, Nothing)
    }
    #[inline]
    fn into_folder(self) -> Self {
        LongFolder(step::<21>(step::<22>(step::<23>(step::<24>(weight::<2>(self.0))))))
    }
    #[inline]
    fn full(&self) -> bool {
        false
    }
}
impl<T> Folder<T> for LongFolder {
    type Result = ();
    #[inline]
    fn consume(self, item: T) -> Self {
        black_box(&item);
        self
    }
    #[inline]
    fn complete(self) {}
    #[inline]
    fn full(&self) -> bool {
        false
    }
}
#[inline(never)]
fn long_plumbing(x: u64, v: &[u16]) {
    v.par_iter().drive(LongFolder(x))
}
/// rayon::iter::filter_map and rayon::iter::extend share another unit (`weight::<1>`). One item, with a long `#[inline]` driver:
/// `FilterMap::drive_unindexed` calls it.
struct LongDrive(u64);
impl ParallelIterator for LongDrive {
    type Item = u64;
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<u64>>(self, c: C) -> C::Result {
        let x = step::<11>(step::<12>(step::<13>(step::<14>(weight::<1>(self.0)))));
        let x = step::<15>(step::<16>(step::<17>(step::<18>(x))));
        c.into_folder().consume(black_box(x)).complete()
    }
}
#[inline(never)]
fn long_filter(x: u64) {
    LongDrive(x).filter_map(|x| if x > 5 { Some(x) } else { None }).for_each(|x| {
        black_box(x);
    })
}
/// One item, with a long `#[inline]` length: `rayon::iter::extend::fast_collect` calls it.
struct LongLen(u64);
impl ParallelIterator for LongLen {
    type Item = u64;
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<u64>>(self, c: C) -> C::Result {
        c.into_folder().consume(self.0).complete()
    }
    #[inline]
    fn opt_len(&self) -> Option<usize> {
        black_box(weight::<1>(self.0));
        None
    }
}
#[inline(never)]
fn long_extend(v: &mut BTreeSet<u64>, x: u64) {
    v.par_extend(LongLen(x))
}

fn main() {
    black_box(prune as fn(_) -> _);
    black_box(prune_set as fn(_, _));
    black_box(long_list as fn(_, _) -> _);
    black_box(long_vec as fn(_, _) -> _);
    black_box(long_join as fn(_) -> _);
    black_box(long_plumbing as fn(_, _));
    black_box(long_filter as fn(_));
    black_box(long_extend as fn(_, _));
}
