//! drop_in_place of a struct holding two L1Map<[u8; 20], [u64; 9]> (layout of node 0x2c94910). Compiled only, never run.
#![allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::ptr::drop_in_place;
unsafe extern "C" { fn _rjem_malloc(s: usize) -> *mut u8; fn _rjem_mallocx(s: usize, f: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32); }
struct J;
#[inline] fn fl(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
  #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(&l); unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } } }
  #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), fl(&l)) } }
}
#[global_allocator] static G: J = J;
type M = L1Map<[u8; 20], [u64; 9]>;
pub struct Two { a: M, b: M }
fn main() {
    black_box(<std::collections::btree_map::IntoIter<[u8; 20], [u64; 9]> as Iterator>::next as *const ());
    black_box(drop_in_place::<M> as *const ());
    black_box(drop_in_place::<Option<Two>> as *const ());
}
