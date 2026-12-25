//! Clean-room model of the #115 consensus server's external-transaction workers. MIT.
//! Only `Server::start_external_txs` is compared. Other bodies are stand-ins, and names are inferred.
#![allow(dead_code)]
use std::{alloc::{GlobalAlloc, Layout}, hint::black_box};

/// Sized jemalloc entry points under their prefixed names.
struct SizedAlloc;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
}
unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => unsafe { _rjem_malloc(layout.size()) },
            flags => unsafe { _rjem_mallocx(layout.size(), flags) },
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), align_flags(&layout)) }
    }
}
#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

/// Uses a value and may panic, as the real callees may.
#[inline(never)]
fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }

pub mod channel;
pub mod server;

/// Scaffolding, not #115 code: bounded channels of other items. Their queue code makes the compiler
/// split this crate into units as #115's split was, with `scheduled` next to its only caller.
#[inline(never)]
fn reserved<T>(permit: tokio::sync::mpsc::Permit<'_, T>, item: T) { permit.send(item) }
macro_rules! keep_reserved { ($($words:literal)*) => { $(black_box(reserved::<[u64; $words]> as fn(_, _));)* }; }
#[inline(never)]
pub fn run() {
    server::keep();
    keep_reserved!(4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35);
}
