#![forbid(unsafe_code)]
use std::io;
use std::num::NonZeroU64;

#[inline(never)]
pub fn grow_witness(v: &mut Vec<NonZeroU64>, x: NonZeroU64) {
    v.push(x);
}

#[inline(never)]
pub fn drop_io_err(e: io::Error) {
    drop(e);
}
