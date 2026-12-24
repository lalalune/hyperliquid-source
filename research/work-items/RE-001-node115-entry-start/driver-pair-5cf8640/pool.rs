#[path = "../receiver-close-5cf8750/receiver.rs"]
mod receiver;
use receiver::Receiver;
use std::sync::atomic::{AtomicUsize, Ordering::*};
#[repr(transparent)]
struct Driver(*mut usize);
#[repr(C)]
pub struct Pool(Driver, Receiver);

#[cfg(not(test))]
extern "Rust" {
    fn shutdown_boundary(pool: *mut Pool, timeout: Option<std::time::Duration>);
    fn release_driver(slot: *const Driver);
}
#[inline(never)]
unsafe fn shutdown(pool: *mut Pool, timeout: Option<std::time::Duration>) {
    shutdown_boundary(pool, timeout)
}
#[no_mangle]
pub unsafe fn timed(pool: *mut Pool, timeout: Option<std::time::Duration>) {
    shutdown(pool, timeout)
}
impl Drop for Pool {
    fn drop(&mut self) {
        unsafe { shutdown(self, None) }
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        unsafe {
            if (*self.0.cast::<AtomicUsize>()).fetch_sub(1, Release) == 1 {
                std::sync::atomic::fence(Acquire);
                release_driver(self);
            }
        }
    }
}
#[no_mangle]
pub unsafe fn drop_pool(slot: *mut Pool) {
    std::ptr::drop_in_place(slot)
}

#[cfg(test)]
static MODE: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
static TRACE: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
fn mark(n: usize) {
    TRACE
        .fetch_update(Relaxed, Relaxed, |t| Some(t * 10 + n))
        .unwrap();
    if MODE.load(Relaxed) == n {
        panic!("injected")
    }
}
#[cfg(test)]
unsafe fn shutdown_boundary(_: *mut Pool, timeout: Option<std::time::Duration>) {
    assert!(timeout.is_none());
    mark(1)
}
#[cfg(test)]
unsafe fn release_driver(_: *const Driver) {
    mark(2)
}

#[test]
fn order() {
    unsafe extern "C-unwind" fn callback(_: usize) {
        mark(3)
    }
    let table = [callback as unsafe extern "C-unwind" fn(usize); 4];
    for count in 1..=2 {
        for inner in 0..=2 {
            for mode in 0..=3 {
                MODE.store(mode, Relaxed);
                TRACE.store(0, Relaxed);
                let mut driver = count;
                let mut words = [inner, 1, 0, 0, table.as_ptr() as usize, 0, 1, 0];
                let ptr = if inner == 0 {
                    std::ptr::null_mut()
                } else {
                    words.as_mut_ptr()
                };
                let pool = Pool(Driver(&mut driver), Receiver(receiver::Handle(ptr)));
                let failed = std::panic::catch_unwind(move || drop(pool)).is_err();
                let mut expected = if count == 1 { 12 } else { 1 };
                if inner != 0 {
                    expected = expected * 10 + 3
                }
                assert_eq!(TRACE.load(Relaxed), expected);
                assert_eq!(
                    failed,
                    mode == 1 || mode == 2 && count == 1 || mode == 3 && inner != 0
                );
                assert_eq!(driver, count - 1);
                if inner != 0 {
                    assert_eq!((words[0], words[6]), (inner - 1, 4))
                }
            }
        }
    }
}
