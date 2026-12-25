#![forbid(unsafe_code)]
//! Clean-room stand-ins for the l1 quantity types used by the BOLE reserve update (RE-001).
//! The manifest sits in l1/src/qtys so panic Locations carry the node #115 path; the checked
//! arithmetic macro is invoked at l1/src/qtys/mod.rs:835:1, the Location all three bodies load.
use std::hint::black_box;
use std::panic::Location;

/// Out-of-line quantity report, reached through GOT 0x64e4ea8 in the target (0x4524e40).
/// Only the call interface is modelled.
#[inline(never)]
pub fn quantity_alert(kind: u64, location: &'static Location<'static>) {
    black_box((kind, location));
    if black_box(kind) > 99 {
        panic!("stand-in");
    }
}

/// Fixed-point one used by share indexes, 10^14.
pub const SCALE: u64 = 100_000_000_000_000;

/// Codes stored at +8 of a failed result: 2, 3, 5 and 6 are observed in 0x5a0b6e0.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MathError {
    E0,
    OutOfRange,
    ZeroInput,
    Overflow,
    E4,
    Underflow,
    DivisionByZero,
    E7,
    E8,
    Missing,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    Mismatch,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Units(pub u64);

/// input * by / divisor, optionally rounded up. A zero input must give zero.
#[inline(always)]
pub fn mul_div(input: Units, by: u64, divisor: u64, up: bool) -> Result<Units, MathError> {
    let product = input.0 as u128 * by as u128;
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let divisor = divisor as u128;
    let quotient = if up {
        product.div_ceil(divisor)
    } else {
        product / divisor
    };
    let out = u64::try_from(quotient).map_err(|_| MathError::Overflow)?;
    if input.0 == 0 && out != 0 {
        return Err(MathError::ZeroInput);
    }
    Ok(Units(out))
}

macro_rules! checked_arithmetic {
    ($t:ident) => {
        impl $t {
            /// Saturating add that reports overflow.
            pub fn add_reported(&mut self, rhs: Self) {
                match self.0.checked_add(rhs.0) {
                    Some(v) => self.0 = v,
                    None => {
                        quantity_alert(0, Location::caller());
                        self.0 = self.0.saturating_add(rhs.0);
                    }
                }
            }
            /// Subtraction that fails instead of wrapping.
            pub fn sub_checked(&mut self, rhs: Self) -> Result<(), MathError> {
                match self.0.checked_sub(rhs.0) {
                    Some(v) => {
                        self.0 = v;
                        Ok(())
                    }
                    None => Err(MathError::Underflow),
                }
            }
        }
    };
}

checked_arithmetic!(Units);

impl std::ops::Add for Units {
    type Output = Units;
    fn add(self, rhs: Units) -> Units {
        match self.0.checked_add(rhs.0) {
            Some(v) => Units(v),
            None => {
                quantity_alert(0, Location::caller());
                Units(self.0.saturating_add(rhs.0))
            }
        }
    }
}
