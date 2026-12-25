//! Stand-in for the crate that turns action text into numbers. It owns a copy of the error drop glue (0x42320d0 in the node).
use l1err::L1Error;
use std::hint::black_box;

pub const MAX_TEXT: usize = 100;

fn may_unwind() {
    if black_box(false) {
        panic!("callee")
    }
}

#[derive(Clone, Copy)]
pub struct Decimal(pub [u32; 4]);

impl Decimal {
    /// Stands for `rust_decimal`'s conversion at 0x5c44b40.
    #[inline(never)]
    pub fn to_f64(&self) -> Option<f64> {
        may_unwind();
        black_box(self);
        black_box(None)
    }
}

/// Stands for 0x43099f0.
#[inline(never)]
pub fn parse_decimal(text: &str) -> Result<Decimal, L1Error> {
    may_unwind();
    black_box(text);
    black_box(Err(L1Error::Last))
}

pub fn to_number(text: &str) -> Result<f64, L1Error> {
    parse_decimal(text)?.to_f64().ok_or(L1Error::NotANumber)
}

/// Gives the reference back if the value is short enough.
pub fn check_length<T>(value: &T, length: impl Fn(&T) -> usize) -> Result<&T, L1Error> {
    if length(value) <= MAX_TEXT {
        Ok(value)
    } else {
        Err(L1Error::TooLong)
    }
}

/// Second user of this crate's drop glue copy, so that it stays an out-of-line function.
#[inline(never)]
pub fn discard(e: L1Error) {
    drop(e)
}
