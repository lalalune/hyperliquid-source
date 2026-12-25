//! ThinLTO link root with zero-dependency jemalloc GlobalAlloc ABI shim.
//! Compiled and compared as an ELF object; never executed against hl-node.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_calloc(n: usize, size: usize) -> *mut c_void;
    fn _rjem_realloc(p: *mut c_void, size: usize) -> *mut c_void;
    fn _rjem_rallocx(p: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(p: *mut c_void, size: usize, flags: c_int);
}

fn flags(align: usize, size: usize) -> c_int {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as c_int
    }
}

struct JemShim;

unsafe impl GlobalAlloc for JemShim {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l.align(), l.size());
        (unsafe {
            if f == 0 {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), f)
            }
        }) as *mut u8
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let f = flags(l.align(), l.size());
        (unsafe {
            if f == 0 {
                _rjem_calloc(1, l.size())
            } else {
                _rjem_mallocx(l.size(), f | 0x40)
            }
        }) as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p.cast(), l.size(), flags(l.align(), l.size())) }
    }

    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let f = flags(l.align(), n);
        (unsafe {
            if f == 0 {
                _rjem_realloc(p.cast(), n)
            } else {
                _rjem_rallocx(p.cast(), n, f)
            }
        }) as *mut u8
    }
}

#[global_allocator]
static ALLOC: JemShim = JemShim;

fn main() {
    let f = std::hint::black_box([
        db::make_dir as *const () as usize,
        db::drop_dir as *const () as usize,
    ]);
    std::process::exit((f[0] ^ f[1]) as i32);
}
