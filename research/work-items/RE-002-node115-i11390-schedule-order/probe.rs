mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct Jemalloc;
    extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_calloc(n: usize, size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
        fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
        fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    fn flags(align: usize, size: usize) -> i32 {
        if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if l.size() == 0 { core::hint::unreachable_unchecked(); }
            let f = flags(l.align(), l.size());
            if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) }
        }
        #[inline]
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            if l.size() == 0 { core::hint::unreachable_unchecked(); }
            let f = flags(l.align(), l.size());
            if f == 0 { _rjem_calloc(1, l.size()) } else { _rjem_mallocx(l.size(), f | 0x40) }
        }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if p.is_null() { core::hint::unreachable_unchecked(); }
            if l.size() == 0 { core::hint::unreachable_unchecked(); }
            _rjem_sdallocx(p, l.size(), flags(l.align(), l.size()))
        }
        #[inline]
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            if l.size() == 0 { core::hint::unreachable_unchecked(); }
            if n == 0 { core::hint::unreachable_unchecked(); }
            let f = flags(l.align(), n);
            if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) }
        }
    }
    #[global_allocator]
    static A: Jemalloc = Jemalloc;
}
#[no_mangle]
pub fn p64(v: &mut Vec<[u64; 8]>, x: [u64; 8]) { v.push(x) }
#[no_mangle]
pub fn q64(v: &mut Vec<[u64; 8]>, x: [u64; 8], y: [u64; 8]) { v.push(x); v.push(y) }
#[no_mangle]
pub fn s64(v: &mut Vec<[u64; 8]>, x: &[[u64; 8]]) { for e in x { v.push(*e) } }
