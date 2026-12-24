#![forbid(unsafe_code)]
//! Time checks.

use std::cell::Cell;
use std::hint::black_box;

use chrono::NaiveDateTime;
use hl_i3908_p02a_one::time::after_seconds;

#[repr(C)]
pub struct Context {
    pub words: [u64; 12],
    pub now: NaiveDateTime, // +0x60
}

/// Target `0x55cf460` (354 B): more than 183 days have passed since `time`.
///
/// The cell keeps the copy of `time` ahead of the first call, as in the target.
#[inline(never)]
pub fn expired_55cf460(context: &Context, time: &Cell<NaiveDateTime>) -> bool {
    let now = context.now;
    now > after_seconds(time.get(), 183.0 * 86_400.0)
}

#[inline(never)]
pub fn anchor() {
    black_box(expired_55cf460 as fn(&Context, &Cell<NaiveDateTime>) -> bool);
}
