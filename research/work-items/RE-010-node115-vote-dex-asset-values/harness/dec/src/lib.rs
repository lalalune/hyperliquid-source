#![forbid(unsafe_code)]
//! Stand-ins for the decimal text reader and for `to_f64` of rust_decimal.
use std::hint::black_box;
use wire::{may_unwind, Error};

#[derive(Clone, Copy)]
pub struct Decimal {
    pub flags: u32,
    pub high: u32,
    pub low: u32,
    pub middle: u32,
}
impl Decimal {
    #[inline(never)]
    pub fn to_f64(&self) -> Option<f64> {
        may_unwind();
        let d = black_box(*self);
        (d.flags < 29).then(|| (d.low as f64 + d.middle as f64 + d.high as f64) / 10f64.powi(d.flags as i32))
    }
}
#[inline(never)]
pub fn parse_decimal(text: &str) -> Result<Decimal, Error> {
    may_unwind();
    match text.parse::<u64>() {
        Ok(n) => Ok(Decimal { flags: 0, high: 0, low: n as u32, middle: (n >> 32) as u32 }),
        Err(_) => Err(Error::Text0(text.to_owned())),
    }
}
