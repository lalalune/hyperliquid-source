#![allow(dead_code)]
//! One stable sort of 32-byte rows: an f64 ordered by its bit pattern, then an optional 20-byte address.
//! The row type is a stand-in with the target layout; the original names are not known.
//! With feature `harness` the crate also holds the stand-in sorts of RE-002-i3929-core-sort-layouts
//! (harness/common/sorts.rs, with its own f64 key replaced by G), whose codegen units give the small sort.
use std::cmp::Ordering;
use std::hint::black_box;
pub type Ad = [u8; 20];
#[cfg(feature = "harness")]
pub mod sorts;
/// f64 ordered by its encoding: non-negative values above negative ones.
#[derive(Clone, Copy)]
pub struct G(pub f64);
impl G {
    #[inline]
    pub fn k(&self) -> u64 {
        let b = self.0.to_bits();
        if b >> 63 == 0 { b | 1 << 63 } else { !b }
    }
}
impl PartialEq for G { #[inline] fn eq(&self, o: &Self) -> bool { self.k() == o.k() } }
impl Eq for G {}
impl PartialOrd for G { #[inline] fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }
impl Ord for G { #[inline] fn cmp(&self, o: &Self) -> Ordering { self.k().cmp(&o.k()) } }
#[no_mangle]
pub fn ev(v: &mut [(G, Option<Ad>)]) { v.sort() }
#[inline(never)]
pub fn run_all() {
    #[cfg(feature = "harness")]
    sorts::run();
    black_box(ev as fn(&mut [(G, Option<Ad>)]));
}
