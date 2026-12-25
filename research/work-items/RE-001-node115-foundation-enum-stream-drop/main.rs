//! RE-001 3906 probe for 0x2a95040 (MIT). Stand-in layout: S = { a: O (enum with two dataless variants in the Vec
//! capacity niche of A.v), y: Y (drop out of line, 0x2ab9750 in 115) }; A = { v: Vec<u8>, e: E }.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Leaf<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for Leaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
#[repr(C)]
pub struct T {
    pub a: Option<String>,
    pub c: Option<Box<dyn Send>>,
    pub d: Leaf<12>,
}
pub enum E {
    Lists(Vec<[u64; 9]>, Vec<[u64; 9]>),
    Full(T),
    Boxed(Box<[u64; 0x306]>),
}
#[repr(C)]
pub struct A {
    pub v: Vec<u8>,
    pub e: E,
}
pub struct Y {
    pub v: Vec<u8>,
    pub w: Vec<String>,
    pub y: Option<Box<dyn Send>>,
    pub z: std::collections::BTreeMap<u64, String>,
    pub a: Leaf<4>,
}
pub enum O {
    Full(A),
    Empty,
    Gone,
}
#[repr(C)]
pub struct S {
    pub a: O,
    pub y: Y,
}
const _: () = {
    assert!(size_of::<E>() == 0x88);
    assert!(size_of::<O>() == 0xa0);
    assert!(size_of::<A>() == 0xa0);
};
#[inline(never)]
fn eat_t(t: T) {
    drop(t)
}
#[inline(never)]
fn eat_y(y: Y) {
    drop(y)
}
fn main() {
    black_box(std::ptr::drop_in_place::<S> as unsafe fn(*mut S));
    black_box(eat_t as fn(T));
    black_box(eat_y as fn(Y));
}
