//! Users that keep the generic helpers out of line (a build device).
use crate::err::L1Error;
use crate::outcomes::{Outcome, Outcomes};
use crate::spot_meta;
use indexmap::IndexMap;
use std::hint::black_box;

#[inline(never)]
fn insert(a: &mut IndexMap<usize, usize>, b: &mut IndexMap<usize, Outcome>, c: &mut IndexMap<u32, usize>, k: usize, v: Outcome) {
    a.insert(k, k);
    b.insert(k, v);
    c.insert(k as u32, k);
    black_box((a.get(&k), c.get(&(k as u32))));
}
#[inline(never)]
fn drops(a: L1Error, b: Result<(), L1Error>) { drop(black_box(a)); drop(black_box(b)); }


/// Never inlined: a small function would be compiled in the driver crate, and the generic function with it.
#[inline(never)]
pub fn keep() {
    black_box(spot_meta::pair_of_number::<spot_meta::Pairs> as fn(_, _) -> _);
    black_box(insert as fn(_, _, _, _, _));
    black_box(drops as fn(_, _));
    black_box(Outcomes::class_token as fn(_, _) -> _);
}
