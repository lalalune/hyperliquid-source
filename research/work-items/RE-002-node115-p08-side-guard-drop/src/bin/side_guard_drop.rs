//! Clone of the two order-book sides ([Side; 2], the L1Map of price levels) and three other users of the level
//! BTreeMap IntoIter. Compiled only, never run: the array clone's unwind guard drop is compared with node 115.
//! Row and Map are layout stand-ins from research/work-items/RE-006-level-iter-5252e30/probe.rs. MIT.
#![allow(dead_code)]
use std::{collections::{BTreeMap, VecDeque}, hint::black_box, num::NonZeroI64};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone)]
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone)]
#[repr(C)]
struct Row([u64; 6], Map<[u64; 2], usize>, VecDeque<[u64; 4]>, [u64; 2]);
type Side = Map<NonZeroI64, Row>;
#[derive(Clone)]
struct Halfs([Side; 2], u64);
#[inline(never)]
fn cl(h: &Halfs) -> Halfs { h.clone() }
#[inline(never)]
fn u1(m: BTreeMap<NonZeroI64, Row>) -> Option<(NonZeroI64, Row)> { m.into_iter().next() }
#[inline(never)]
fn u2(m: BTreeMap<NonZeroI64, Row>) -> Option<(NonZeroI64, Row)> { m.into_iter().next_back() }
#[inline(never)]
fn u3(m: BTreeMap<NonZeroI64, Row>) -> usize { m.into_iter().skip(1).count() }
fn main() {
    // controls.py builds with --cfg single_user: the IntoIter drop then has one user and is inlined.
    #[cfg(not(single_user))]
    {
        black_box(u1(black_box(BTreeMap::new())));
        black_box(u2(black_box(BTreeMap::new())));
        black_box(u3(black_box(BTreeMap::new())));
    }
    let h = black_box(Halfs([Map::Small(VecDeque::new()), Map::Large(BTreeMap::new())], 0));
    black_box(cl(&h));
}
