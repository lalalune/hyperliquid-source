// SPDX-License-Identifier: MIT
//! Error layout: the model of RE-005 / RE-001-i3925-vaults-error-drop (112 bytes, 418 variants), with a one-byte code in
//! variant 241. Only the tags are taken from the node; names are numbers.
include!("tags.rs");

/// One-byte status code (17 values; the exchange functions use 0x11 for success).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Code { C0, C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16 }

impl From<Code> for Error {
    #[inline(always)]
    fn from(c: Code) -> Self {
        Error::E241(c)
    }
}

/// Stand-in for the decimal text reader 0x43099f0 (its body is not modelled).
#[inline(never)]
pub fn parse_decimal(s: &str) -> Result<rust_decimal::Decimal, Error> {
    s.parse().map_err(|_| Error::E62(s.to_owned()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Round {
    Down,
    Up,
    HalfEven,
}

/// Stand-in for the scaler 0x421e9d0 (its body is not modelled).
#[inline(never)]
pub fn to_units(d: rust_decimal::Decimal, mode: Round, digits: u8) -> Result<u64, Error> {
    if std::hint::black_box((mode as u8, digits)).0 == 7 {
        return Err(Error::E172);
    }
    Ok(d.mantissa() as u64)
}

/// Longest text that an action may carry in such a field.
pub const MAX_TEXT: usize = 100;

pub trait Check {
    fn check(&self) -> Result<(), Error>;
}

impl Check for String {
    fn check(&self) -> Result<(), Error> {
        if self.len() > MAX_TEXT {
            return Err(Error::E344);
        }
        Ok(())
    }
}

/// A value from an action that has not been checked yet.
pub struct Unchecked<T>(pub T);

impl<T: Check> Unchecked<T> {
    pub fn get(&self) -> Result<&T, Error> {
        self.0.check()?;
        Ok(&self.0)
    }
}
