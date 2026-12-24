//! Stored spot book indices to `(index, &book)` pairs, node #115 `0x2360700..0x2360833`.
//! Independently authored. Built as an rlib, then ThinLTO-linked into an empty program.
#![deny(warnings)]

/// Allocator with the call shape of the jemalloc `GlobalAlloc` in the node. The symbols stay
/// unresolved: nothing here is run.
mod heap {
    use core::alloc::{GlobalAlloc, Layout};

    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    #[inline]
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }

    struct Heap;

    // SAFETY: forwards to the jemalloc ABI with one layout for both calls.
    unsafe impl GlobalAlloc for Heap {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = match flags(l) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            };
            // SAFETY: `GlobalAlloc::alloc` returns null or a block aligned as requested. Both have
            // remainder zero, so this does not assume that the allocation succeeds.
            #[cfg(not(plain))]
            unsafe {
                core::hint::assert_unchecked(p.addr() % l.align() == 0)
            };
            p
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l)) }
        }
    }

    #[global_allocator]
    static HEAP: Heap = Heap;
}

/// Spot book: 0x120 bytes. Its fields are not used here.
#[repr(C)]
pub struct Book([u64; 36]);

/// Collects the pairs. The mapped iterator is `{begin, end, &books}`, passed by reference. It is
/// exported: the node returns the result pointer in `rax`, which a private function does not.
#[inline(never)]
pub fn collect_pairs<'a, F>(
    it: core::iter::Map<core::slice::Iter<'a, usize>, F>,
) -> Vec<(usize, &'a Book)>
where
    F: FnMut(&'a usize) -> (usize, &'a Book),
{
    it.collect()
}

/// Keeps order and repetitions. An index past the end panics at the `books[i]` bounds check.
pub fn book_refs<'a>(indices: &'a [usize], books: &'a Vec<Book>) -> Vec<(usize, &'a Book)> {
    collect_pairs(indices.iter().map(|&i| (i, &books[i])))
}

/// Second collector. It models nothing in the node: with it, the `Vec` allocation code of the
/// standard library stays shared until the ThinLTO link instead of being inlined early.
#[inline(never)]
pub fn copy_indices(indices: &[u64]) -> Vec<u64> {
    indices.iter().copied().collect()
}

type BookRefs = for<'a> fn(&'a [usize], &'a Vec<Book>) -> Vec<(usize, &'a Book)>;
pub static KEEP: (BookRefs, fn(&[u64]) -> Vec<u64>) = (book_refs, copy_indices);
