use rust_decimal::{prelude::ToPrimitive, Decimal};
use status::Status;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// How a fractional scaled value is handled. The byte values are observed, the
/// names are descriptive.
#[derive(Clone, Copy)]
pub enum Rounding {
    /// Any remaining fraction is refused.
    Exact,
    /// Rounds only when the value is within 0.001 of an integer.
    Near,
    /// Always rounds, half to even.
    Always,
}

fn scaled_integer(value: &Decimal, rounding: Rounding, digits: u8) -> Option<u64> {
    let factor = 10u64.checked_pow(digits.into())?;
    let mut scaled = value.checked_mul(Decimal::from(factor))?;
    match rounding {
        Rounding::Exact => {}
        Rounding::Near => {
            let change = scaled.checked_sub(scaled.round())?;
            if change.abs() < Decimal::new(1, 3) {
                if !change.is_zero() {
                    build_mode::summary();
                }
                scaled = scaled.round();
            }
        }
        Rounding::Always => scaled = scaled.round(),
    }
    if !scaled.fract().is_zero() {
        return None;
    }
    scaled.to_u64().filter(|units| *units < i64::MAX as u64)
}

/// `value * 10^digits` as an integer below `i64::MAX`, or error variant 172.
#[inline(never)]
pub fn scale_decimal(value: &Decimal, rounding: Rounding, digits: u8) -> Result<u64, Status> {
    match scaled_integer(value, rounding, digits) {
        Some(units) => Ok(units),
        None => Err(Status::V172),
    }
}

fn main() {
    let scale: fn(&Decimal, Rounding, u8) -> Result<u64, Status> = scale_decimal;
    for rounding in [Rounding::Exact, Rounding::Near, Rounding::Always] {
        let _ = black_box(black_box(scale)(&black_box(Decimal::ONE), black_box(rounding), black_box(3)));
    }
    black_box(build_mode::names_a_path());
}
