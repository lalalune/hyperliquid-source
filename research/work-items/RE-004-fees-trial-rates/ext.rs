#![forbid(unsafe_code)]
//! Boundary model for fee trial text. Error layout and decimal fixture adapted
//! from RE-010-i3912-vote-global-number-parsers/ext (MIT).
use std::hint::black_box;

pub struct Text(pub String);

impl Text {
    pub fn checked(&self) -> Result<&String, Error<'_>> {
        if self.0.len() <= 100 {
            Ok(&self.0)
        } else {
            Err(Error::TooLong(&self.0))
        }
    }
}

// Model the observed size, alignment, discriminant niche and drop boundary.
// Only 0xaf and 0x158 have assigned meanings in this comparison.
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Error<'a> {
    Invalid(String) = 0,
    Context(u64, String),
    Position(String, u64),
    Pair(String, String),
    Range(u64, u64, String),
    Span(String, u32, String),
    Related(u64, String, String),
    Triple(String, String, String),
    NoFloat = 0xaf,
    TooLong(&'a String) = 0x158,
    Wide([u128; 6]) = 417,
}

// Give the helper crate its own use of the nontrivial error drop glue.
pub fn discard(errors: Vec<Error<'_>>) {
    drop(errors);
}

pub struct Decimal([u32; 4]);

impl Decimal {
    // Test double for 0x5c44b40, limited to the small positive fixtures.
    #[inline(never)]
    pub fn to_f64(&self) -> Option<f64> {
        let [scale, _, units, _] = black_box(self.0);
        if scale > 28 {
            return None;
        }
        Some(units as f64 / 10f64.powi(scale as i32))
    }
}

// Test double for 0x43099f0. Deliberately limited syntax and coefficient.
#[inline(never)]
pub fn parse_decimal(text: &str) -> Result<Decimal, Error<'_>> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    match format!("{whole}{part}").parse::<u32>() {
        Ok(units) => Ok(Decimal([part.len() as u32, 0, units, 0])),
        Err(_) => Err(Error::Invalid(text.to_owned())),
    }
}

// 0x421e4e0. ThinLTO also imports this for the first three fields.
pub fn number(s: &String) -> Result<f64, Error<'_>> {
    parse_decimal(s)?.to_f64().ok_or(Error::NoFloat)
}

#[cfg(not(compact))]
pub fn discard_one(error: Error<'_>) {
    drop(error);
}
