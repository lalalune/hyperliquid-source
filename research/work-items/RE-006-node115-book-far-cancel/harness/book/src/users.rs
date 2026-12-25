//! Build devices only: linked but not compared.
use crate::book::*;
use indexmap::IndexMap;
use rustc_hash::FxBuildHasher;
use std::collections::BTreeSet;
use std::hint::black_box;

/// Other users of the id map, so that its lookup keeps a function of its own beside `get`.
#[inline(never)]
fn more_ids(m: &mut IndexMap<u64, usize, FxBuildHasher>, k: u64) -> bool { m.swap_remove(&k); m.insert(k, 1); m.pop(); m.contains_key(&k) }
/// The selector as a function (node: 0x59130b0).
#[inline(never)]
fn select(s: &UserState, slab: &Slab<BookOrder>, all: bool) -> BTreeSet<u64> { s.ids(slab, all) }

/// Keeps the functions of this crate in the program.
#[inline(never)]
pub fn keep() {
    black_box(crate::sweep::far::<CopyA> as fn(_, _, _, _));
    black_box(crate::sweep::far::<CopyB> as fn(_, _, _, _));
    black_box(more_ids as fn(_, _) -> _);
    black_box(select as fn(_, _, _) -> _);
}
