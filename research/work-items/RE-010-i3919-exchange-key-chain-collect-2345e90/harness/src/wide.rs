//! Elements collected from rows.into_iter().map(..).chain(last) (see RE-010-node115-key-string-chain-fold).
use std::hint::black_box;
#[repr(C)]
pub struct Elem { pub k: u64, pub z: u64, pub s: String }
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
#[inline(never)]
pub fn produce(src: Vec<(u64, String)>, last: Option<Elem>) -> Vec<Elem> {
    src.into_iter().map(|(k, s)| Elem { k, z: 0, s }).chain(last).collect()
}
