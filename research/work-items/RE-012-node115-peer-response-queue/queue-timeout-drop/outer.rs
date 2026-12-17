//! Independent queue timeout drop projection. External declarations stand for
//! observed helper boundaries only. Never link to a captured program.
use std::sync::atomic::{AtomicUsize, Ordering};
#[repr(transparent)]
pub struct Owner<'a, const K: u8>(&'a AtomicUsize);
#[cfg(not(test))]
extern "Rust" {
    fn zero(x: &mut &AtomicUsize);
    fn other(x: &mut &AtomicUsize);
    fn timer(x: &mut Timer);
    fn inner(x: &mut Inner);
}
impl<const K: u8> Drop for Owner<'_, K> {
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            unsafe {
                if K == 0 {
                    zero(&mut self.0)
                } else {
                    other(&mut self.0)
                }
            }
        }
    }
}
#[repr(u8)]
pub enum Driver<'a> {
    A(Owner<'a, 0>),
    B(Owner<'a, 1>),
}
#[repr(C)]
struct Timer([u64; 12]);
#[repr(C)]
struct Inner(u64);
#[inline(never)]
fn release_timer(t: &mut Timer) {
    unsafe { timer(t) }
}
impl Drop for Timer {
    fn drop(&mut self) {
        release_timer(self)
    }
}
#[inline(never)]
fn release_inner(t: &mut Inner) {
    unsafe { inner(t) }
}
#[repr(C)]
struct Deadline<'a> {
    driver: Driver<'a>,
    timer: Timer,
}
#[repr(C)]
pub struct Queue<'a> {
    deadline: Deadline<'a>,
    inner: Inner,
}
impl Drop for Queue<'_> {
    fn drop(&mut self) {
        release_inner(&mut self.inner)
    }
}
#[no_mangle]
pub static DROP: unsafe fn(*mut Queue<'static>) = std::ptr::drop_in_place;

// Normal and unwinding helper returns in an isolated offline fixture.
#[cfg(test)]
use fixture::{inner, other, timer, zero};
#[cfg(test)]
mod fixture {
    use super::*;
    use std::{cell::RefCell, panic::catch_unwind};
    thread_local! {static TRACE:RefCell<String>=const {RefCell::new(String::new())};}
    thread_local! {static FAIL_DRIVER:std::cell::Cell<bool>=const {std::cell::Cell::new(false)};}
    fn record(c: char) {
        TRACE.with(|t| t.borrow_mut().push(c));
        if matches!(c, 'A' | 'B') && FAIL_DRIVER.get() {
            panic!("driver")
        }
    }
    pub(super) unsafe fn zero(x: &mut &AtomicUsize) {
        record('A');
        assert_eq!(x.load(Ordering::Relaxed), 0)
    }
    pub(super) unsafe fn other(x: &mut &AtomicUsize) {
        record('B');
        assert_eq!(x.load(Ordering::Relaxed), 0)
    }
    pub(super) unsafe fn inner(x: &mut Inner) {
        record('I');
        if x.0 == 1 {
            panic!("inner")
        }
    }
    pub(super) unsafe fn timer(x: &mut Timer) {
        record('T');
        if x.0[0] == 2 {
            panic!("timer")
        }
    }
    #[test]
    fn release_order() {
        for variant in [false, true] {
            for count in [1, 2, usize::MAX] {
                for fault in 0..4 {
                    if fault == 3 && count != 1 {
                        continue;
                    }
                    FAIL_DRIVER.set(fault == 3);
                    let refs = AtomicUsize::new(count);
                    let driver = if variant {
                        Driver::B(Owner(&refs))
                    } else {
                        Driver::A(Owner(&refs))
                    };
                    let queue = Queue {
                        deadline: Deadline {
                            driver,
                            timer: Timer([fault; 12]),
                        },
                        inner: Inner(fault),
                    };
                    assert_eq!(catch_unwind(move || drop(queue)).is_err(), fault != 0);
                    assert_eq!(refs.load(Ordering::Relaxed), count - 1);
                    let trace = TRACE.with(|t| t.take());
                    println!("{variant} {count} {fault} {trace}");
                    assert_eq!(
                        trace,
                        if count != 1 {
                            "IT"
                        } else if variant {
                            "IBT"
                        } else {
                            "IAT"
                        }
                    );
                }
            }
        }
    }
}
