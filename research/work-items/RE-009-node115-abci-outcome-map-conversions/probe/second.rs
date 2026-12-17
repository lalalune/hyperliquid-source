//! Map conversions and glue of the second `apply_block` copy, whose outcome drop may unwind.
include!("alloc.rs");
extern crate up;
use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place as glue;
use up::*;
type Pair = (u64, Bundle);

#[inline(never)]
pub fn promote(d: VecDeque<Pair>) -> BTreeMap<u64, Bundle> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn demote(d: BTreeMap<u64, Bundle>) -> VecDeque<Pair> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn find(q: &VecDeque<Pair>, k: &u64) -> Result<usize, usize> {
    q.binary_search_by(|e| e.0.cmp(k)).map(|x| x ^ 5)
}

fn main() {
    use std::hint::black_box as b;
    b(push as fn(_, _));
    b(build as fn(_) -> _);
    b(promote as fn(_) -> _);
    b(demote as fn(_) -> _);
    b(find as fn(_, _) -> _);
    b(glue::<BTreeMap<u64, Bundle>> as unsafe fn(_));
    b(glue::<Vec<Bundle>> as unsafe fn(_));
    b(glue::<Pair> as unsafe fn(_));
}
