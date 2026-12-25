//! Quantity helpers (l1/src/qtys).
pub mod impl_wei;
use std::panic::Location;
use base::overflow_event;
pub use impl_wei::Wei;

pub const SCALE: u64 = 100_000_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum MathError { E0, E1, ZeroInput, Overflow, E4, Underflow, DivisionByZero, Value, E8, Missing, E10 }

/// input * by / divisor, optionally rounded up. A zero input must give zero.
#[inline]
pub fn mul_div(input: u64, by: u64, divisor: u64, up: bool) -> Result<u64, MathError> {
    let product = input as u128 * by as u128;
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let divisor = divisor as u128;
    let quotient = if up { product.div_ceil(divisor) } else { product / divisor };
    let out = u64::try_from(quotient).map_err(|_| MathError::Overflow)?;
    if input == 0 && out != 0 {
        return Err(MathError::ZeroInput);
    }
    Ok(out)
}

macro_rules! usd {
    () => { impl std::ops::AddAssign for Usd { #[inline] fn add_assign(&mut self, r: Self) { self.0 = match self.0.checked_add(r.0) { Some(v) => v, None => { overflow_event(0, Location::caller()); self.0.saturating_add(r.0) } } } } };
}
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Usd(pub u64);

usd!();

