#![forbid(unsafe_code)]
//! The action error and the functions that the three parsers call. In #115 those are separate
//! functions (0x41d5960, 0x421e630, 0x43099f0, 0x5c44b40); the bodies here only stand for them.
use std::hint::black_box;

pub const MAX_TEXT: usize = 100;

/// 112 bytes with a u16 tag; `Result` uses tag 0x1a2 for `Ok`. The payload variants only give the
/// error a release function of its own, as in #115. The three named tags are the target's.
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Error {
    Text0(String) = 0,
    Text1(u64, String),
    Text2(String, u64),
    Text3(String, String),
    Text4(u64, u64, String),
    Text5(String, u32, String),
    Text6(u64, String, String),
    Text7(String, String, String),
    NotANumber = 0xaf,
    TooLong = 0x158,
    Nested(Nested) = 416,
    Wide([u128; 6]) = 417,
}

/// A payload that is released by a separate function.
#[derive(Debug, PartialEq)]
pub struct Nested(pub Box<u64>);

impl Drop for Nested {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

/// The target's callers have landing pads for these calls.
fn may_unwind() {
    if black_box(false) {
        panic!("callee");
    }
}

/// Text from the action that has not been checked.
pub struct Unvalidated(pub String);

impl Unvalidated {
    /// The text, if `check_number` accepts it.
    pub fn number(self) -> Result<String, Error> {
        check_number(&self.0)?;
        Ok(self.0)
    }

    /// The text, if it has at most 100 bytes.
    pub fn short(self) -> Result<String, Error> {
        if self.0.len() <= MAX_TEXT {
            return Ok(self.0);
        }
        Err(Error::TooLong)
    }
}

/// `rust_decimal::Decimal` has the same size and alignment.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Decimal(pub [u32; 4]);

impl Decimal {
    /// Stands for 0x5c44b40.
    #[inline(never)]
    pub fn to_f64(&self) -> Option<f64> {
        may_unwind();
        let [scale, high, low, middle] = black_box(self.0);
        if scale > 28 {
            return None;
        }
        let units = low as f64 + middle as f64 * 2f64.powi(32) + high as f64 * 2f64.powi(64);
        Some(units / 10f64.powi(scale as i32))
    }
}

/// Stands for 0x43099f0.
#[inline(never)]
pub fn parse_decimal(text: &str) -> Result<Decimal, Error> {
    may_unwind();
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    match format!("{whole}{part}").parse::<u64>() {
        Ok(units) => Ok(Decimal([part.len() as u32, 0, units as u32, (units >> 32) as u32])),
        Err(_) => Err(Error::Text0(text.to_owned())),
    }
}

/// Stands for 0x41d5960.
#[inline(never)]
pub fn check_number(text: &String) -> Result<(), Error> {
    may_unwind();
    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    match parse_decimal(text)?.to_f64() {
        Some(_) => Ok(()),
        None => Err(Error::NotANumber),
    }
}

/// Stands for 0x421e630.
#[inline(never)]
pub fn parse_number(text: String) -> Result<f64, Error> {
    may_unwind();
    text.parse().map_err(|_| Error::Text0(text))
}
