#![forbid(unsafe_code)]

use std::panic::Location;
use std::sync::atomic::{AtomicUsize, Ordering};

static OVERFLOW_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline(never)]
#[cold]
pub fn overflow_event(kind: u8, loc: &'static Location<'static>) {
    OVERFLOW_COUNT.fetch_add(kind as usize + loc.line() as usize, Ordering::Relaxed);
}
