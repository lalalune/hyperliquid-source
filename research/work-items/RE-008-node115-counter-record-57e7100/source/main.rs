use std::alloc::{GlobalAlloc, Layout};

struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }

    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;
use std::hint::black_box;
use cc::Counter;
mod fnd {
    use std::hint::black_box;
    use cc::Counter;
    pub struct V(pub [u64; 30]);
    pub struct Map(pub [u64; 4]);
    pub struct Entry<'a>(pub &'a mut Map, pub [u64; 3], pub Counter);
    extern "Rust" {
        fn map_entry(m: &mut Map, k: Counter) -> Entry<'_>;
    }
    impl Map {
        #[inline(never)]
        pub fn entry(&mut self, k: Counter) -> Entry<'_> { unsafe { map_entry(self, k) } }
    }
    impl<'a> Entry<'a> {
        #[inline(never)]
        pub fn or_insert_with<F: FnOnce() -> V>(self, f: F) -> &'a mut V { let v = f(); black_box(&self); Box::leak(Box::new(v)) }
    }
}
mod cons {
    use cc::Counter;
    use super::fnd::{Map, V};
    extern "Rust" {
        fn hist_new(s: &str) -> V;
        fn hist_record(v: &mut V, x: u64);
    }
    pub struct Counters { pub map: Map }
    impl Counters {
        #[inline(never)]
        pub fn record(&mut self, c: Counter, x: u64) {
            let name = format!("consensus/{c}");
            unsafe { hist_record(self.map.entry(c).or_insert_with(|| hist_new(&name)), x) }
        }
    }
}
fn main() {
    let mut c = black_box(cons::Counters { map: fnd::Map([0; 4]) });
    c.record(black_box(Counter::B), black_box(3));
}
