//! Offline report sink. Keep the location argument and observe the code.
#![forbid(unsafe_code)]
use std::cell::Cell;

thread_local! {
    static CODE: Cell<Option<u64>> = const { Cell::new(None) };
}

#[inline(never)]
#[track_caller]
pub fn report(code: u64) {
    assert_eq!(CODE.replace(Some(code)), None);
}

pub fn take() -> Option<u64> {
    CODE.take()
}
