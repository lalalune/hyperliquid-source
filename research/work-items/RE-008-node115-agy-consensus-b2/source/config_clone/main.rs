use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;

extern "C" {
    #[link_name = "malloc"]
    fn libc_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
}

struct SizedAlloc;
unsafe impl GlobalAlloc for SizedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 8 { libc_malloc(layout.size()) } else { _rjem_mallocx(layout.size(), 0) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() != 0 { _rjem_sdallocx(ptr, layout.size(), 0); }
    }
    unsafe fn realloc(&self, ptr: *mut u8, _layout: Layout, new_size: usize) -> *mut u8 {
        _rjem_rallocx(ptr, new_size, 0)
    }
}
#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

pub struct Cv {
    pub raw: Vec<u64>,
}
impl Clone for Cv {
    #[inline(never)]
    fn clone(&self) -> Self {
        let p = black_box(self);
        if black_box(false) { panic!(); }
        Self { raw: p.raw.clone() }
    }
}
impl Drop for Cv {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.raw);
        if black_box(false) { panic!(); }
    }
}

#[derive(Clone)]
pub struct ConfigA {
    pub s0: String,
    pub b0: bool,
    pub u0: u64,
    pub u1: u64,
    pub u2: u64,
    pub u3: u64,
    pub s1: String,
    pub b1: bool,
    pub f0: f64,
    pub cv: Cv,
    pub b2: bool,
    pub b3: bool,
    pub s2: String,
    pub f1: f64,
    pub b5: u8,
    pub opt17: Option<[u8; 16]>,
}

#[inline(never)]
fn clone_config_a(c: &ConfigA) -> ConfigA { c.clone() }
#[inline(never)]
fn use1(c: &ConfigA) { black_box(clone_config_a(c)); }
fn main() {
    black_box(use1 as fn(&ConfigA));
}
