use std::hint::black_box;

use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

// Call shape of tikv-jemallocator 0.6: the symbols stay undefined, the program is never run.
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_calloc(number: usize, size: usize) -> *mut c_void;
    fn _rjem_mallocx_zeroed(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn _rjem_rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
}

struct Jemalloc;

fn flags(layout: &Layout, size: usize) -> c_int {
    if layout.align() <= 16 && layout.align() <= size { 0 } else { layout.align().trailing_zeros() as c_int }
}

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(&layout, layout.size());
        (if f == 0 { unsafe { _rjem_malloc(layout.size()) } } else { unsafe { _rjem_mallocx(layout.size(), f) } }) as *mut u8
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let f = flags(&layout, layout.size());
        (if f == 0 { unsafe { _rjem_calloc(1, layout.size()) } } else { unsafe { _rjem_mallocx_zeroed(layout.size(), f) } }) as *mut u8
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr as *mut c_void, layout.size(), flags(&layout, layout.size())) }
    }
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let f = flags(&layout, size);
        (if f == 0 { unsafe { _rjem_realloc(ptr as *mut c_void, size) } } else { unsafe { _rjem_rallocx(ptr as *mut c_void, size, f) } }) as *mut u8
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[inline(never)]
fn convert(error: rocksdb::Error) -> anyhow::Error {
    anyhow::Error::from(error)
}

fn main() {
    let text = std::env::args().next().unwrap_or_default();
    let error = black_box(convert(rocksdb::Error::new(text)));
    println!("{error:?} {error} {}", error.chain().count());
    println!("{}", error.downcast_ref::<rocksdb::Error>().is_some());
    if let Ok(inner) = error.downcast::<rocksdb::Error>() {
        println!("{inner}");
    }
}
