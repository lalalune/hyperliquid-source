//! Drivers for the action-wire error Display helpers. Only built, never run.
use core::fmt;
use lend::BorrowLendError;
use std::hint::black_box;

/// Outer error: the lend error, or an internal error (tag 12, the niche after the 12 lend tags).
pub enum LendActionError {
    Lend(BorrowLendError),
    Internal,
}

impl fmt::Display for LendActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Internal => f.write_str("Internal error"),
            Self::Lend(e) => fmt::Display::fmt(e, f),
        }
    }
}

pub enum FastCancelError {
    NeverPlaced,
    NotEligible,
}

impl fmt::Display for FastCancelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEligible => f.write_str("Order not eligible for fast cancel."),
            Self::NeverPlaced => f.write_str("Order was never placed, already canceled, or filled."),
        }
    }
}

#[inline(never)]
fn show(a: &LendActionError, b: &FastCancelError) -> String {
    format!("lend {a}, cancel {b}")
}

fn main() {
    let a: &LendActionError = unsafe { &*black_box(core::ptr::null::<LendActionError>()) };
    let b: &FastCancelError = unsafe { &*black_box(core::ptr::null::<FastCancelError>()) };
    black_box(show(a, b));
    // f64 Debug passes min_precision 1 to the shortest float writer, so LTO keeps that parameter as #115 does.
    black_box(format!("{:?}", black_box(1.5f64)));
}
