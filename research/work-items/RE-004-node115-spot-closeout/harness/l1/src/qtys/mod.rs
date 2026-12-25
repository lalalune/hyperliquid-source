//! Signed notional quantity. An overflowing sum is reported (0x4524e40 in the node) and then clamped.
mod impl_ntl;

use std::hint::black_box;
use std::panic::Location;

/// Boundary of the report. Public, so it is called through the GOT; it may unwind.
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
    if black_box(false) { panic!("quantity alert") }
}

#[derive(Clone, Copy, Default)]
pub struct SignedNtl(pub i64);

impl SignedNtl {
    pub fn from_unsigned(value: u64) -> Self { SignedNtl(i64::try_from(value).unwrap()) }
}
