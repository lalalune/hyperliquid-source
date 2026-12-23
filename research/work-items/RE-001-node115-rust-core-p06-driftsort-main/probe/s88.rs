// MIT. driftsort_main probe for 88-byte rows, align 8, not Freeze, with drop glue (0x36f55a0, 0x4f406a0, 0x4f407c0); build with 4 codegen units.
// Row types are layout stand-ins. jemalloc shim from RE-001-node115-foundation-l1map-set-struct-drop/probe/main.rs.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::alloc::{GlobalAlloc, Layout};
extern "C" { fn _rjem_malloc(s: usize) -> *mut u8; fn _rjem_mallocx(s: usize, f: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32); }
struct J;
#[inline] fn fl(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
  #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(&l); if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
  #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), fl(&l)) }
}
#[global_allocator] static G: J = J;
macro_rules! inst { ($($n:ident $k:ty, $v:ty;)*) => { $( #[no_mangle] pub fn $n(r: Vec<($k, $v)>) -> BTreeMap<$k, $v> { r.into_iter().collect() } )* }; }
inst! {
  c1 u64, (std::sync::OnceLock<String>, [u64; 6]);
}
fn main() {}
