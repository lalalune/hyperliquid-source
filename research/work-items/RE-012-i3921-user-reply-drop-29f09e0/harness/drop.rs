//! Layout model of the 0x50-byte reply dropped at node 115 0x29f09e0. Names and element contents are stand-ins.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
/// 0xa0-byte row: six owned buffers, the last one optional.
#[repr(C)]
pub struct A { a: String, b: String, c: String, d: String, e: String, f: Option<String>, g: [u64; 2] }
/// 0x70-byte row: two owned buffers and two trees (+0x40, +0x58).
#[repr(C)]
pub struct B { a: String, b: String, n: [u64; 2], m: BTreeMap<u64, u64>, o: BTreeMap<u64, u64> }
pub struct Row { s: Vec<u64>, v: u64 }
pub enum L1 { Deque(VecDeque<Row>), Map(BTreeMap<Vec<u64>, u64>) }
/// 0x50-byte row: one owned buffer and a deque-or-tree map with 32-byte deque rows (+0x18).
#[repr(C)]
pub struct C { a: String, m: L1, x: [u64; 3] }
#[repr(C)]
pub struct Reply { a: Vec<A>, b: Vec<B>, c: Vec<C>, f: f64 }
/// Other users of the row destructors: they keep the row drops out of line, as in the node.
pub mod ka { #[inline(never)] pub fn f() { std::hint::black_box(std::ptr::drop_in_place::<super::A> as unsafe fn(*mut super::A)); } }
pub mod kc { #[inline(never)] pub fn f() { std::hint::black_box(std::ptr::drop_in_place::<super::C> as unsafe fn(*mut super::C)); } }
/// Unrelated code: it only shifts how rustc merges the crate into six codegen units.
pub mod kz { #[inline(never)] pub fn f(x: &mut [u64]) { for i in 1..x.len() { x[i] ^= x[i-1].rotate_left(5).wrapping_mul(x[0]) % (i as u64 + 7); } x.sort_unstable(); } }
pub mod ky { #[inline(never)] pub fn f(x: &mut [u32]) { x.sort(); for i in 1..x.len() { x[i] ^= x[i-1].rotate_left(5); } } }
fn main() {
    kc::f();
    ka::f();
    kz::f(black_box(&mut [1u64; 40]));
    ky::f(black_box(&mut [1u32; 40]));
    black_box(std::ptr::drop_in_place::<Reply> as unsafe fn(*mut Reply));
}
