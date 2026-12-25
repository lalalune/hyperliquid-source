//! RE-010 probe (MIT): <Vec<Asset> as Clone>::clone for the 32-byte perp asset row that node 115 0x5b48bb0 clones.
//! Asset follows the layout of RE-010-i3919-exchange-perp-meta-clone (perp.rs): a byte, the coin name, a NonZeroU32
//! and a three-state byte enum; field names are hypotheses. Plain Vec::clone (no slice-bound hint), unlike 0x23225a0.
//! The allocator forwards like tikv-jemallocator; the jemalloc symbols stay unresolved and nothing is executed.
#[derive(Clone)]
pub struct Asset(pub u8, pub Coin, pub std::num::NonZeroU32, pub Mode);
#[derive(Clone)]
pub struct Coin(pub String);
#[derive(Clone)]
pub enum Mode {
    Normal,
    NoCross,
    StrictIsolated,
}
#[unsafe(no_mangle)]
pub static CLONE: fn(&Vec<Asset>) -> Vec<Asset> = <Vec<Asset> as Clone>::clone;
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

