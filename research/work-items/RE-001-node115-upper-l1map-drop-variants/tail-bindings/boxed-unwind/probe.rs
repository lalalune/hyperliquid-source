#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
#[repr(C)]
pub struct Item<const N: usize>([u64; N]);
impl<const N: usize> Drop for Item<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { cleanup(self.0.as_mut_ptr()) }
    }
}
#[no_mangle]
pub fn dispose_small(x: Box<Item<8>>) {
    drop(x)
}
#[no_mangle]
pub fn dispose_large(x: Box<Item<73>>) {
    drop(x)
}
#[cfg(not(test))]
extern "Rust" {
    fn cleanup(p: *mut u64);
}

#[cfg(test)]
static DROPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
unsafe fn cleanup(p: *mut u64) {
    DROPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if *p != 0 {
        panic!("synthetic destructor");
    }
}
#[test]
fn both_exits() {
    use std::panic::catch_unwind;
    for first in [0, 1] {
        let small = Box::new(Item([first; 8]));
        let large = Box::new(Item([first; 73]));
        assert_eq!(catch_unwind(|| dispose_small(small)).is_err(), first != 0);
        assert_eq!(catch_unwind(|| dispose_large(large)).is_err(), first != 0);
    }
    assert_eq!(DROPS.load(std::sync::atomic::Ordering::SeqCst), 4);
}
