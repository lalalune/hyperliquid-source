#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Unstarted and suspended jobs. The measurements cover cancellation only.
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};
// Keep opaque, potentially unwinding callees out of the measured functions.
macro_rules! opaque {
    () => {{ let mut a = [0u64; 8]; opaque!(@ a 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); }};
    (@ $a:ident $($n:literal)*) => { $(
        $a[$n % 8] = black_box($a[($n * 3) % 8] ^ $n);
        if black_box($a[$n % 8] == $n) { black_box(&mut $a); }
    )* };
}
use std::sync::{
    atomic::{AtomicU8, AtomicUsize, Ordering},
    Arc,
};
struct Worker;
impl Drop for Worker {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
#[repr(C)]
struct Pool(AtomicU8, [u64; 4]);
impl Drop for Pool {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
#[cold]
#[inline(never)]
pub fn slow(lock: &AtomicU8, timeout: Option<std::time::Duration>) -> bool {
    black_box((lock, timeout));
    if black_box(false) {
        panic!()
    }
    black_box(true)
}
fn release<T>(sem: &Pool, count: usize, guard: &T) {
    opaque!();
    if black_box(false) {
        panic!()
    }
    black_box((sem, count, guard));
}
#[repr(C)]
struct Permit(
    Arc<Pool>,
    u32,
    u64,
    #[cfg(not(unpinned))] std::marker::PhantomPinned,
);
impl Drop for Permit {
    #[inline(always)]
    fn drop(&mut self) {
        let sem = &*self.0;
        let n = self.1 as usize;
        if n != 0 {
            if sem
                .0
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                std::hint::cold_path();
                slow(&sem.0, None);
            }
            release(sem, n, &sem.0)
        }
    }
}
#[repr(C)]
struct Vtable {
    entries: [usize; 4],
    cancel: fn(&Task),
}
#[repr(C)]
struct Task(AtomicUsize, usize, &'static Vtable);
struct Join(&'static Task);
impl Drop for Join {
    #[inline(always)]
    fn drop(&mut self) {
        let t = self.0;
        if t.0
            .compare_exchange(
                0xcc,
                if cfg!(changed_state) { 0x85 } else { 0x84 },
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            (t.2.cancel)(t);
        }
    }
}
impl Future for Join {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        black_box((self, cx));
        black_box(Poll::Pending)
    }
}
struct Inputs<const CALL: bool>(Option<u128>, [u128; 32]);
impl<const CALL: bool> Drop for Inputs<CALL> {
    fn drop(&mut self) {
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box((self, CALL));
    }
}
pub struct Work<const CALL: bool> {
    worker: Arc<Worker>,
    inputs: Inputs<CALL>,
    permit: Permit,
}
async fn submit<const CALL: bool>(work: Work<CALL>, a: u64, b: u64, c: u64, d: u64) {
    black_box((work, a, b, c, d));
    if let Some(task) = black_box(None) {
        Join(task).await;
    }
}
pub fn entry(estimate: Work<false>, call: Work<true>) {
    black_box(release::<AtomicU8> as fn(&Pool, usize, &AtomicU8));
    black_box(std::mem::drop::<Permit> as fn(Permit));
    {
        drop(black_box(
            Box::pin(submit::<false>(estimate, 1, 2, 3, 4)) as Pin<Box<dyn Future<Output = ()>>>
        ));
        drop(black_box(
            Box::pin(submit::<true>(call, 1, 2, 3, 4)) as Pin<Box<dyn Future<Output = ()>>>
        ));
    }
}
