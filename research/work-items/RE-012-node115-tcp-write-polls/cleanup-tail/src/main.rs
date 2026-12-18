//! Cleanup-tail probe (RE-012 tcp-write-polls). Clean-room model of the node 115 per-asset mark
//! collection (Vec<u64>::into_par_iter().filter_map(..).collect()), used here for the rayon-core
//! join_context closure 0x2951bf0. Model from RE-007-node115-risk-mark-collect with a Vec source. MIT.
use px::{Mark, quote, Book, Books, Ctx, Oracle, OraclePx, Params};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;


pub fn pick<'a>(skip: &'a BTreeSet<u64>, books: &'a Books, ctx: &'a Ctx, oracle: &'a Oracle, p: &'a Params)
    -> impl Fn(u64) -> Option<(u64, Mark)> + Sync + Send + 'a {
    move |asset| {
        if skip.contains(&asset) {
            return None;
        }
        let i = (asset % 10000) as usize;
        let book = &books[i];
        // Upvar order in node 115 is (skip, books, ctx, oracle, p): ctx is mentioned before oracle.
        let ctx = ctx;
        let px = oracle.px(asset);
        Some((asset, match quote(ctx, asset, px, book, p) {
            Some(q) => Mark::Computed(q.px),
            None => Mark::Oracle(px),
        }))
    }
}

#[inline(never)]
pub fn marks(ids: Vec<u64>, skip: &BTreeSet<u64>, books: &Books, ctx: &Ctx, oracle: &Oracle, p: &Params) -> Vec<(u64, Mark)> {
    ids.into_par_iter().filter_map(pick(skip, books, ctx, oracle, p)).collect()
}

fn main() {
    #[cfg(feature = "company")]
    company::keep();
    #[cfg(feature = "vecpad")]
    vecpad::keep();
    black_box(px::push_mark as fn(_, _));
    let ids: Vec<u64> = (0..black_box(64u64)).collect();
    let skip: BTreeSet<u64> = (0..black_box(5u64)).collect();
    let books = Books((0..64).map(|i| Book { w: [i; 36] }).collect());
    let oracle = Oracle((0..64).map(|i| OraclePx { px: i, rest: [0; 11] }).collect());
    let ctx = Ctx { w: [3; 45], on: black_box(true) };
    let v = marks(ids, &skip, &books, &ctx, &oracle, &Params { k: 7 });
    black_box(v.len());
}

#[cfg(feature = "company")]
mod company {
use std::collections::LinkedList; use std::hint::black_box;
#[inline(never)] pub fn ll0(n: usize) -> usize { let mut l: LinkedList<Vec<[u8; 1]>> = LinkedList::new(); for _ in 0..n { l.push_back(Vec::new()); } let mut m = LinkedList::new(); m.push_front(vec![[0; 1]; n]); l.append(&mut m); l.len() }
#[inline(never)] pub fn ll1(n: usize) -> usize { let mut l: LinkedList<Vec<[u16; 2]>> = LinkedList::new(); for _ in 0..n { l.push_back(Vec::new()); } let mut m = LinkedList::new(); m.push_front(vec![[0; 2]; n]); l.append(&mut m); l.len() }
#[inline(never)] pub fn ll2(n: usize) -> usize { let mut l: LinkedList<Vec<[u32; 3]>> = LinkedList::new(); for _ in 0..n { l.push_back(Vec::new()); } let mut m = LinkedList::new(); m.push_front(vec![[0; 3]; n]); l.append(&mut m); l.len() }
#[inline(never)] pub fn ll3(n: usize) -> usize { let mut l: LinkedList<Vec<[u64; 4]>> = LinkedList::new(); for _ in 0..n { l.push_back(Vec::new()); } let mut m = LinkedList::new(); m.push_front(vec![[0; 4]; n]); l.append(&mut m); l.len() }
#[inline(never)] pub fn ll4(n: usize) -> usize { let mut l: LinkedList<Vec<[u8; 5]>> = LinkedList::new(); for _ in 0..n { l.push_back(Vec::new()); } let mut m = LinkedList::new(); m.push_front(vec![[0; 5]; n]); l.append(&mut m); l.len() }
pub fn keep() { black_box([ll0 as *const (), ll1 as *const (), ll2 as *const (), ll3 as *const (), ll4 as *const ()]); }
}

#[cfg(feature = "vecpad")]
mod vecpad {
use rayon::iter::{IndexedParallelIterator, ParallelDrainRange}; use std::hint::black_box;
macro_rules! pads { ($($f:ident $n:literal),*) => {
    $(#[inline(never)] pub fn $f(n: usize) -> usize {
        let mut v: Vec<[u8; $n]> = Vec::with_capacity(n); let d = v.par_drain(..); d.len() })*
    pub fn keep() { black_box([$($f as *const ()),*]); }
} }
pads!(v33 33, v34 34, v35 35, v36 36, v37 37, v38 38);
}
