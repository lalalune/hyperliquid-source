//! Jemalloc entry-point declarations matching node #115's `_rjem_sdallocx`
//! deallocation boundary. Nothing is linked; only the compiled object is inspected.

struct Je;

extern "C" {
    fn _rjem_malloc(n: usize) -> *mut u8;
    fn _rjem_mallocx(n: usize, f: i32) -> *mut u8;
    fn _rjem_calloc(c: usize, n: usize) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, n: usize, f: i32);
    fn _rjem_realloc(p: *mut u8, n: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, n: usize, f: i32) -> *mut u8;
}

fn flags(a: usize, n: usize) -> i32 {
    if a <= 16 && a <= n {
        0
    } else {
        a.trailing_zeros() as i32
    }
}

unsafe impl std::alloc::GlobalAlloc for Je {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        let f = flags(l.align(), l.size());
        if f == 0 {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), f)
        }
    }

    unsafe fn alloc_zeroed(&self, l: std::alloc::Layout) -> *mut u8 {
        let f = flags(l.align(), l.size());
        if f == 0 {
            _rjem_calloc(1, l.size())
        } else {
            _rjem_mallocx(l.size(), f | 0x40)
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        _rjem_sdallocx(p, l.size(), flags(l.align(), l.size()))
    }

    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, n: usize) -> *mut u8 {
        let f = flags(l.align(), n);
        if f == 0 {
            _rjem_realloc(p, n)
        } else {
            _rjem_rallocx(p, n, f)
        }
    }
}

#[global_allocator]
static HEAP: Je = Je;
