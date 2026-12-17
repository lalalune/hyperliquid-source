//! RE-010 layout probe for the target-utilization delta at #115 0x36a0fe0.
//! Names, unread words and the opaque error variant are assumptions. Offsets,
//! rounding and status values are those recorded in
//! ../RE-010-node115-exchange-liquidity/README.md.
#![forbid(unsafe_code)]

const SCALE: u64 = 100_000_000_000_000;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum MathError {
    ZeroInput = 2,
    Overflow = 3,
    DivisionByZero = 6,
}

/// The unconstructed variant only forces a result returned through memory.
#[repr(u8)]
pub enum ReserveError {
    ZeroInput = 2,
    Overflow = 3,
    DivisionByZero = 6,
    Opaque([u8; 24]) = 17,
}

impl From<MathError> for ReserveError {
    #[inline(always)]
    fn from(error: MathError) -> Self {
        match error {
            MathError::ZeroInput => Self::ZeroInput,
            MathError::Overflow => Self::Overflow,
            MathError::DivisionByZero => Self::DivisionByZero,
        }
    }
}

#[repr(C)]
pub struct Side {
    shares: u64,
    unread: [u64; 2],
    index: u64,
}

#[repr(C)]
pub struct Reserve {
    unread: [u64; 8],
    borrow: Side,
    supply: Side,
}

#[inline(always)]
fn checked(input: u64, quotient: u128) -> Result<u64, MathError> {
    u64::try_from(quotient)
        .map_err(|_| MathError::Overflow)
        .and_then(|out| {
            if input == 0 && out != 0 {
                return Err(MathError::ZeroInput);
            }
            Ok(out)
        })
}

#[inline(always)]
fn mul_div(input: u64, by: u64, divisor: u64, up: bool) -> Result<u64, MathError> {
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let product = input as u128 * by as u128;
    let divisor = divisor as u128;
    checked(input, if up { product.div_ceil(divisor) } else { product / divisor })
}

#[inline(always)]
fn fraction(amount: u64, scaled: u64) -> Result<u64, MathError> {
    checked(amount, amount as u128 * scaled as u128 / SCALE as u128)
}

/// Both conversions have run before either error is looked at.
#[inline(always)]
fn both(
    borrowed: Result<u64, MathError>,
    supplied: Result<u64, MathError>,
) -> Result<(u64, u64), MathError> {
    Ok((borrowed?, supplied?))
}

#[inline(never)]
pub fn target_delta(reserve: &Reserve, borrow: bool, target: u64) -> Result<u64, ReserveError> {
    let Reserve { borrow: b, supply: s, .. } = reserve;
    let borrowed = mul_div(b.shares, b.index, SCALE, true);
    let supplied = mul_div(s.shares, s.index, SCALE, false);
    #[cfg(not(inlined))]
    let (borrowed, supplied) = both(borrowed, supplied)?;
    #[cfg(inlined)]
    let (borrowed, supplied) = (borrowed?, supplied?);
    let (shares, index) = if borrow {
        let ceiling = fraction(supplied, target)?;
        let limit = mul_div(ceiling, SCALE, b.index, false)?;
        (limit.saturating_sub(b.shares), b.index)
    } else {
        let minimum = mul_div(borrowed, SCALE, target, true)?;
        let required = mul_div(minimum, SCALE, s.index, true)?;
        (s.shares.saturating_sub(required), s.index)
    };
    Ok(mul_div(shares, index, SCALE, false)?)
}
