//! Indirect result probe only. The native error payload is unknown.
#![forbid(unsafe_code)]
use exchange::bole_reserve::{BoleMathError, ReserveRecord};

#[repr(u8)]
pub enum Error {
    ZeroInputNonZeroOutput = 2,
    Overflow = 3,
    DivisionByZero = 6,
    Opaque([u8; 24]) = 17,
}

pub fn delta(r: &ReserveRecord, borrow: bool, rate: u64) -> Result<u64, Error> {
    r.max_delta_wei_for_target_utilization(borrow, rate)
        .map_err(|e| match e {
            BoleMathError::ZeroInputNonZeroOutput => Error::ZeroInputNonZeroOutput,
            BoleMathError::Overflow => Error::Overflow,
            BoleMathError::DivisionByZero => Error::DivisionByZero,
            BoleMathError::BelowMinNotional | BoleMathError::Insolvency => unreachable!(),
        })
}
