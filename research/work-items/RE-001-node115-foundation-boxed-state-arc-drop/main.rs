//! RE-001 3906 probe for 0x2e04380 (MIT). Stand-in layout: S = { c: C (0x450 B, drop glue out of line), boxed: Box<Big>
//! (0x42c8 B, dropped and freed out of line), count: Arc<AtomicU64> (drop_slow shared from crate up) }.
use std::hint::black_box;
use std::sync::{Arc, atomic::AtomicU64};
pub struct Leaf<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for Leaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
pub struct Big {
    pub a: Leaf<100>,
    pub b: Vec<u64>,
    pub c: Leaf<200>,
    pub d: String,
    pub e: Leaf<300>,
    pub f: Vec<String>,
    pub g: Leaf<1526>,
    pub h: Option<Box<dyn Send>>,
}
pub struct C {
    pub v: Vec<u8>,
    pub w: Vec<String>,
    pub x: Vec<Vec<u64>>,
    pub y: Option<Box<dyn Send>>,
    pub z: std::collections::BTreeMap<u64, String>,
    pub a: Leaf<124>,
}
#[inline(never)]
fn eat_c(c: C) {
    drop(c)
}
pub struct S {
    pub boxed: Box<Big>,
    pub count: Arc<AtomicU64>,
    pub c: C,
}
#[inline(never)]
fn eat(b: Box<Big>) {
    drop(b)
}
const _: () = {
    assert!(size_of::<S>() == 0x460 && size_of::<C>() == 0x450 && size_of::<Big>() == 0x42c8);
    assert!(std::mem::offset_of!(S, c) == 0 && std::mem::offset_of!(S, boxed) == 0x450);
    assert!(std::mem::offset_of!(S, count) == 0x458);
};
fn main() {
    up::release(black_box(Arc::new(AtomicU64::new(1))));
    let b: Box<Big> = unsafe { Box::new_zeroed().assume_init() };
    eat(black_box(b));
    black_box(std::ptr::drop_in_place::<S> as unsafe fn(*mut S));
    black_box(eat_c as fn(C));
}
