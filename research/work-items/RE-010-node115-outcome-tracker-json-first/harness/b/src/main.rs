use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

const ALIGNOF_MAX_ALIGN_T: usize = 16;
const MALLOCX_ZERO: c_int = 0x40;

extern "C" {
    #[link_name = "_rjem_malloc"]
    fn je_malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    fn je_calloc(number: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    fn je_mallocx(size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    fn je_rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    fn je_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"]
    fn je_sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
}

#[inline]
fn layout_to_flags(align: usize, size: usize) -> c_int {
    if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
        0
    } else {
        align.trailing_zeros() as c_int
    }
}

macro_rules! assume {
    ($e:expr) => {
        if !($e) {
            core::hint::unreachable_unchecked();
        }
    };
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            je_malloc(layout.size())
        } else {
            je_mallocx(layout.size(), flags)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            je_calloc(1, layout.size())
        } else {
            je_mallocx(layout.size(), flags | MALLOCX_ZERO)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        assume!(!ptr.is_null());
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        je_sdallocx(ptr as *mut c_void, layout.size(), flags)
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        assume!(layout.size() != 0);
        assume!(new_size != 0);
        let flags = layout_to_flags(layout.align(), new_size);
        let ptr = if flags == 0 {
            je_realloc(ptr as *mut c_void, new_size)
        } else {
            je_rallocx(ptr as *mut c_void, new_size, flags)
        };
        ptr as *mut u8
    }
}

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// The reader of the first band, instantiated in this crate: its codegen units then hold nothing but this record.
#[cfg(feature = "solo")]
#[inline(never)]
fn solo(b: &[u8]) {
    use fam_a_decode::*;
    use std::hint::black_box;
    contexts::<oracle_hip3::OutcomeTracker>(b);
    walk_set::<User>(black_box(Default::default()));
    walk_set::<Token>(black_box(Default::default()));
    rows::<User, oracle_hip3::OutcomeDeployerState>(black_box(Default::default()));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    #[cfg(feature = "solo")]
    if a.len() > 1 { solo(a[1].as_bytes()); }
    #[cfg(not(feature = "solo"))]
    if a.len() > 1 { fam_a_decode::exercise_all(a[1].as_bytes()); }
}
