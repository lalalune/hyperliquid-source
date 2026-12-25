//! Boundary of the profiled lock 0x4f18290: takes the lock, then runs the closure.
use std::{hint::black_box, panic::Location};

pub struct Lock(pub [u64; 5]);
pub enum Label { Text(&'static str), #[allow(dead_code)] Named(&'static str) }

impl Lock {
    #[inline(never)]
    #[track_caller]
    pub fn with<R>(&self, f: impl FnOnce() -> R, mode: u32) -> R {
        black_box((self, mode, Location::caller()));
        if black_box(false) { panic!() }
        f()
    }
}
