use std::io::Error;

#[cfg(pointer)]
#[no_mangle]
pub static DESTROY: unsafe fn(*mut Error) = std::ptr::drop_in_place::<Error>;

#[no_mangle]
pub fn replace(slot: &mut Option<Error>, next: Error) {
    *slot = Some(next);
}

#[cfg(not(test))]
mod allocation {
    use std::alloc::{GlobalAlloc, Layout};

    extern "C" {
        fn allocate(size: usize, align: usize) -> *mut u8;
        fn release(ptr: *mut u8, size: usize, flags: u32);
    }
    struct Probe;
    #[global_allocator]
    static ALLOC: Probe = Probe;
    unsafe impl GlobalAlloc for Probe {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            allocate(layout.size(), layout.align())
        }
        #[inline(always)]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let a = layout.align();
            let flags = if a > 16 || a > layout.size() {
                a.trailing_zeros()
            } else {
                0
            };
            release(ptr, layout.size(), flags)
        }
    }
}

#[no_mangle]
pub fn discard(pair: (Error, Error)) {
    drop(pair);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug)]
    struct Payload(bool);
    impl std::error::Error for Payload {}
    impl std::fmt::Display for Payload {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("fixture")
        }
    }
    impl Drop for Payload {
        fn drop(&mut self) {
            DROPS.fetch_add(1, SeqCst);
            assert!(!self.0, "fixture unwind");
        }
    }
    #[test]
    fn ownership() {
        for errno in [i32::MIN, -1, 0, 4, 5, i32::MAX] {
            for unwind in [false, true] {
                let mut old = Some(Error::other(Payload(unwind)));
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    replace(&mut old, Error::from_raw_os_error(errno))
                }));
                assert_eq!(result.is_err(), unwind);
                assert_eq!(old.unwrap().raw_os_error(), Some(errno));
                assert_eq!(DROPS.swap(0, SeqCst), 1);
            }
        }
    }
}
