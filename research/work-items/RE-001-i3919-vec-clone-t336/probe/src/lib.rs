//! RE-001 probe (MIT): alloc Vec<T>::clone for a 0x150-byte, 16-aligned element whose Clone is out of
//! line, node 115 FDE 0x5b48d60 (element clone 0x5acd160, unwind guard drop_in_place::<Vec<T>> 0x5b145b0).
//! T is a layout stand-in; the allocator forwards like tikv-jemallocator. Names are invented.
use std::hint::black_box;
pub struct T(pub [u128; 21]);
impl Clone for T {
    #[inline(never)]
    fn clone(&self) -> Self { T(black_box(self.0)) }
}
impl Drop for T {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.0); }
}
#[unsafe(no_mangle)]
pub fn zz(v: &Vec<T>) -> Vec<T> { v.clone() }
#[unsafe(no_mangle)]
pub fn zz2(v: &Vec<T>) -> usize { v.clone().len() }

use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

