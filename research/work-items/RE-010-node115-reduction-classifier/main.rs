#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/action-dispatch/src/dispatch.rs"]
mod dispatch;
use dispatch::{Modification, Rows};
use std::hint::black_box;

// Only the short-lived length error is constructed here. The owned alternatives
// model the out-of-line destructor and the observed footprint of the error slot.
#[repr(u16)]
enum Fault {
    TooLong = 0x158,
    Owned(Vec<String>) = 400,
    Nested(Vec<Vec<String>>) = 412,
    Other([u128; 6]) = 417,
}

#[inline(never)]
pub fn reducing(rows: &Rows<Modification>) -> bool {
    if rows.0.len().min(10_001) == 10_001 {
        drop(Fault::TooLong);
        return true;
    }
    rows.0.iter().all(|row| row.flag)
}

fn main() {
    black_box(reducing as *const ());
    black_box(std::mem::drop::<Fault> as *const ());
}
