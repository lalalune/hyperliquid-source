#![allow(dead_code)]
use std::ptr::NonNull;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
#[repr(C)]
struct State(
    AtomicUsize,
    [u8; 32],
    AtomicU8,
    [u8; 39],
    std::cell::UnsafeCell<u8>,
    [u8; 7],
    AtomicUsize,
);
extern "C" {
    #[cold]
    fn wait(p: *const AtomicU8, x: std::mem::MaybeUninit<u64>, y: u32);
}
extern "C-unwind" {
    fn signal(p: *mut u8, q: *const AtomicU8);
}
#[inline(never)]
fn notify(p: *mut u8, q: *const AtomicU8) {
    unsafe { signal(p, q) }
}
struct Owner(NonNull<State>);
struct Guard<'a>(&'a NonNull<State>, NonNull<State>);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        unsafe {
            if self.1.as_ref().0.fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                release(self.0);
            }
        }
    }
}
extern "C-unwind" {
    fn release(p: &NonNull<State>);
}
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            let _guard = Guard(&self.0, self.0);
            let p = self.0.as_ptr();
            if (*p).6.fetch_sub(1, Ordering::AcqRel) == 1 {
                let q = &(*p).2;
                if q.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_err()
                {
                    wait(q, std::mem::MaybeUninit::uninit(), 1000000000)
                }
                let hook = p.cast::<u8>().add(16);
                (*p).4.get().write(1);
                notify(hook, q);
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
