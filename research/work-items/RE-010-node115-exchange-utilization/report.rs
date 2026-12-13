//! Count calls to the saturation reporter. No logging backend is reconstructed.
#![forbid(unsafe_code)]
use std::cell::Cell;

thread_local! {
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

#[inline(never)]
#[track_caller]
pub fn report(flag: u64) {
    assert_eq!(flag, 0);
    COUNT.with(|count| count.set(count.get() + 1));
}

pub fn take() -> usize {
    COUNT.with(|count| count.replace(0))
}
