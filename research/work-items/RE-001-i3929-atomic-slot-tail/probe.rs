use std::sync::atomic::{AtomicUsize, Ordering};
extern "C" {
    fn slow(p: *mut *mut AtomicUsize);
}
unsafe fn build<const N: usize>(p: *mut *mut AtomicUsize) {
    let slot = p.add(N);
    if (**slot).fetch_sub(1, Ordering::Release) == 1 {
        slow(slot)
    }
}
fn main() {
    std::hint::black_box((build::<2> as *const (), build::<5> as *const ()));
}
