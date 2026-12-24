//! Upstream crate that already instantiates `Vec<u64>::push`. `RawVec::grow_one` is `#[inline(never)]`, so rustc lets a
//! dependent crate reuse this copy; compiled `pic` (the rustc default for an rlib) it is reached through the GOT.
#[inline(never)]
pub fn push(v: &mut Vec<u64>, x: u64) {
    v.push(x)
}
