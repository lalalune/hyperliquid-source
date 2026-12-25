//! Items that node 115 reaches from the setter through its GOT. Layouts are partial stand-ins.
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
pub mod jemalloc {
    use std::alloc::{GlobalAlloc, Layout};
    use std::hint::unreachable_unchecked;
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe {
                match (layout.size(), flags(layout)) {
                    (0, _) => unreachable_unchecked(),
                    (size, 0) => _rjem_malloc(size),
                    (size, flags) => _rjem_mallocx(size, flags),
                }
            }
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe {
                if layout.size() == 0 || ptr.is_null() {
                    unreachable_unchecked()
                }
                _rjem_sdallocx(ptr, layout.size(), flags(layout))
            }
        }
        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            unsafe { _rjem_rallocx(ptr, size, flags(layout)) }
        }
    }
    #[global_allocator]
    static JEMALLOC: Jemalloc = Jemalloc;
}
#[repr(C)]
pub struct DailyLiner {
    pub dir: String,
    pub words: [u64; 18],
    pub hourly: bool,
    pub b: bool,
    pub flush: bool,
}
unsafe extern "Rust" {
    pub safe fn liner_new(name: &str) -> DailyLiner;
    pub safe fn liner_hourly(l: DailyLiner) -> DailyLiner;
    pub safe fn replica_bucket() -> Option<String>;
    safe fn close(l: &mut DailyLiner);
}
impl Drop for DailyLiner {
    #[inline(never)]
    fn drop(&mut self) {
        close(self)
    }
}
pub static FLUSH: AtomicBool = AtomicBool::new(false);
pub struct Hub(pub Option<Vec<u8>>, pub [u64; 3]);
impl Drop for Hub {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.1);
    }
}
pub fn hub_drop(h: Arc<Hub>) {
    drop(h)
}
