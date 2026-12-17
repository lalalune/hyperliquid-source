// RE-010 #3924. Model of the twin action handlers at 0x283c0b0 and 0x283c800 (129 B each), called from the
// direct dispatcher at 0x2bdb920. The handler is the same source as RE-010-node115-zero-set-handlers (timed
// copies 0x532eb50 / 0x532fb80); this crate also defines the jemalloc global allocator shim (copied from
// RE-010-node115-venue-name-handlers), and in that build BTreeMap::insert on the empty map is inlined down to
// VacantEntry::insert_entry, which is the shape of these copies. Names are a model; see README.md.
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::hint::black_box;
mod je {
    use std::alloc::GlobalAlloc;
    use std::alloc::Layout;
    use std::ffi::c_int;
    use std::ffi::c_void;
    extern {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut c_void;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: c_int) -> *mut c_void;
        #[link_name = "_rjem_calloc"]
        fn calloc(n: usize, size: usize) -> *mut c_void;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
        #[link_name = "_rjem_realloc"]
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        #[link_name = "_rjem_rallocx"]
        fn rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    }
    const ALIGNOF_MAX_ALIGN_T: usize = 16;
    fn layout_to_flags(align: usize, size: usize) -> c_int {
        if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
            0
        } else {
            align.trailing_zeros() as c_int
        }
    }
    pub struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                malloc(layout.size())
            } else {
                mallocx(layout.size(), flags)
            };
            ptr as *mut u8
        }
        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                calloc(1, layout.size())
            } else {
                mallocx(layout.size(), flags | 0x40)
            };
            ptr as *mut u8
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr.is_null() || layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            sdallocx(ptr as *mut c_void, layout.size(), flags)
        }
        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if layout.size() == 0 || new_size == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), new_size);
            let ptr = if flags == 0 {
                realloc(ptr as *mut c_void, new_size)
            } else {
                rallocx(ptr as *mut c_void, new_size, flags)
            };
            ptr as *mut u8
        }
    }
}
#[global_allocator]
static GLOBAL: je::Jemalloc = je::Jemalloc;

#[repr(u16)]
pub enum ActionError {
    Other([u128; 6]),
    Text(String) = 0x10,
    Last = 0x1a1,
}

/// Variant 0 carries nothing (one dispatcher arm stores only the tag); variant 1 carries a set
/// (another dispatcher arm stores tag 1 with an empty set).
pub enum Scope {
    Empty,
    Set(BTreeSet<u64>),
}

pub struct Payload(pub [u64; 4]);

pub fn zero_set_handler(_payload: &Payload) -> Result<Scope, ActionError> {
    let mut set = BTreeSet::new();
    set.insert(0);
    Ok(Scope::Set(set))
}

fn main() {
    black_box(zero_set_handler as *const ());
}
