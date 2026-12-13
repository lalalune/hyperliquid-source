//! Layout probe for RE-010. Only error tags 2, 3 and 16 are reachable here.
#![forbid(unsafe_code)]

use exchange::bole_reserve::{
    shares_to_wei_ceil, shares_to_wei_floor, BoleMathError, ReserveRecord, BOLE_SCALE,
};

#[derive(Debug, PartialEq)]
#[repr(u8)]
pub enum ReserveError {
    ZeroInputNonZeroOutput = 2,
    Overflow = 3,
    DivisionByZero = 6,
    BelowMinNotional = 7,
    Insolvency = 16,
    // Force an indirect result. The payload, size and discriminant of this
    // unconstructed variant are experimental, outside the measured paths.
    Opaque([u8; 24]) = 17,
}

impl From<BoleMathError> for ReserveError {
    #[inline(always)]
    fn from(error: BoleMathError) -> Self {
        match error {
            BoleMathError::ZeroInputNonZeroOutput => Self::ZeroInputNonZeroOutput,
            BoleMathError::Overflow => Self::Overflow,
            BoleMathError::DivisionByZero => Self::DivisionByZero,
            BoleMathError::BelowMinNotional => Self::BelowMinNotional,
            BoleMathError::Insolvency => Self::Insolvency,
        }
    }
}

#[inline(always)]
fn word(record: &ReserveRecord, at: usize) -> u64 {
    u64::from_le_bytes(record.0[at..at + 8].try_into().unwrap())
}

#[inline(always)]
#[cfg(not(unpaired))]
fn pair(record: &ReserveRecord) -> Result<(u64, u64), BoleMathError> {
    let borrow = shares_to_wei_ceil(word(record, 0x40), word(record, 0x58));
    let supply = shares_to_wei_floor(word(record, 0x60), word(record, 0x78));
    Ok((borrow?, supply?))
}

pub fn utilization(record: &ReserveRecord) -> Result<u64, ReserveError> {
    #[cfg(unpaired)]
    let (borrowed, supplied) = {
        let borrow = shares_to_wei_ceil(word(record, 0x40), word(record, 0x58));
        let supply = shares_to_wei_floor(word(record, 0x60), word(record, 0x78));
        (borrow?, supply?)
    };
    #[cfg(not(unpaired))]
    let (borrowed, supplied) = pair(record)?;
    if supplied == 0 {
        return Ok(0);
    }
    let ratio = (u128::from(borrowed) * u128::from(BOLE_SCALE)) / u128::from(supplied);
    if ratio > u128::from(u64::MAX) {
        Err(BoleMathError::Overflow.into())
    } else {
        Ok((ratio as u64).min(BOLE_SCALE))
    }
}

#[cfg(not(unpaired))]
pub fn equity(record: &ReserveRecord) -> Result<u64, ReserveError> {
    #[inline(always)]
    fn add(left: u64, right: u64) -> u64 {
        left.checked_add(right).unwrap_or_else(|| {
            report::report(0);
            left.saturating_add(right)
        })
    }
    #[inline(always)]
    fn inner(record: &ReserveRecord) -> Result<u64, BoleMathError> {
        let (borrowed, supplied) = pair(record)?;
        let assets = add(word(record, 0x18), borrowed);
        let liabilities = add(word(record, 0x28), supplied);
        let surplus = assets
            .checked_sub(liabilities)
            .ok_or(BoleMathError::Insolvency)?;
        let fees = add(word(record, 0x20), word(record, 0x28));
        Ok(add(fees, surplus))
    }
    Ok(inner(record)?)
}
