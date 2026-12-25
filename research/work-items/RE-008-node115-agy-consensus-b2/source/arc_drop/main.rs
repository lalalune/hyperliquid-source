extern crate hashbrown;

use hashbrown::raw::RawTable;
use std::collections::HashMap;
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

extern "C" {
    #[link_name = "malloc"]
    fn libc_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
}
extern "Rust" {
    fn ext_drop_140(p: *mut ExtDrop140);
}

struct SizedAlloc;
unsafe impl GlobalAlloc for SizedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 8 {
            libc_malloc(layout.size())
        } else {
            _rjem_mallocx(layout.size(), 0)
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() != 0 {
            let flags = if layout.align() <= 8 {
                0
            } else if layout.size() < 16 {
                4
            } else {
                0
            };
            _rjem_sdallocx(ptr, layout.size(), flags);
        }
    }
    unsafe fn realloc(&self, ptr: *mut u8, _layout: Layout, new_size: usize) -> *mut u8 {
        _rjem_rallocx(ptr, new_size, 0)
    }
}
#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

#[repr(align(16))]
#[derive(Clone, Copy)]
pub struct Val16Copy([u8; 16]);

#[repr(C)]
pub struct LruLike {
    pub map: RawTable<Val16Copy>,
    pub extra: [u64; 5],
}
impl Drop for LruLike {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.extra);
    }
}

pub struct ExtDrop140 {
    pub b: bool,
    pub pad: [u64; 4],
}
impl Drop for ExtDrop140 {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ext_drop_140(self) };
    }
}

pub struct Sub2a8 {
    pub b: bool,
    pub pad: [u64; 0x2a0 / 8],
}
impl Drop for Sub2a8 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.pad);
    }
}

pub struct Sub40 {
    pub pad: [u64; 0xb0 / 8],
}
impl Drop for Sub40 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.pad);
    }
}

pub struct OptInner {
    pub map48: HashMap<u64, [u64; 5]>,
    pub s40: Sub40,
    pub p1a: u64,
    pub p1b: u64,
    pub dur: Duration,
}

#[repr(C)]
pub struct OptWrap {
    pub head: u64,
    pub inner: OptInner,
}

pub struct InnerPrefix {
    pub p6b8: NonZeroU64,
    pub lru: LruLike,
    pub s20: String,
    pub ext140: ExtDrop140,
    pub sub1: Sub2a8,
    pub sub2: Sub2a8,
    pub opt: Option<OptWrap>,
    pub p10: Option<u64>,
}

pub struct Sub708 {
    pub pad: [u64; 0x6d0 / 8],
}
impl Drop for Sub708 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.pad);
    }
}

pub struct SubDd8 {
    pub pad: [u64; 0x6c0 / 8],
}
impl Drop for SubDd8 {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.pad);
    }
}

pub struct Big5a8 {
    pub prefix: InnerPrefix,
    pub sub708: Sub708,
    pub subdd8: SubDd8,
}

fn drop_arc(x: Arc<Big5a8>) {
    drop(x);
}

fn main() {
    black_box(drop_arc as fn(Arc<Big5a8>));
    black_box(std::mem::size_of::<Big5a8>());
}
