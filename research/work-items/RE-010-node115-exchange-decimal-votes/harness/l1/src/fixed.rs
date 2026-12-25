// SPDX-License-Identifier: MIT
//! Fractions with 14 decimals out of vote texts.
use errm::{parse_decimal, Code, Error, Unchecked};
use rust_decimal::{
    prelude::{FromPrimitive, ToPrimitive},
    Decimal,
};

pub const ONE: u64 = 100_000_000_000_000;

/// The value of a decimal without fraction, below `i64::MAX`.
fn whole(d: Decimal) -> Result<u64, Error> {
    if !d.fract().is_zero() {
        return Err(Error::E172);
    }
    d.to_u64().filter(|n| *n < i64::MAX as u64).ok_or_else(|| Error::E172)
}

/// `d * by` as an integer; no rounding.
fn scale(d: Decimal, by: u64) -> Result<u64, Error> {
    let m = match d.checked_mul(Decimal::new(by as i64, 0)) {
        Some(m) => m,
        None => return Err(Error::E172),
    };
    whole(m)
}

/// 0x42151f0: a fraction with 14 decimals.
pub(crate) fn fraction(d: Decimal) -> Option<u64> {
    scale(d, ONE).ok()
}

/// The error is built first and dropped on success.
pub fn decimal_from_f64(v: f64) -> Result<Decimal, Error> {
    Ok(Decimal::from_f64(v).ok_or(Error::E176)?)
}

fn to_f64(v: u64) -> f64 {
    v as f64 / ONE as f64
}

/// The second threshold that belongs to a loan-to-value ratio: halfway to one, or `2v / (1 + v)` below one half.
fn upper(v: u64) -> u64 {
    if v >= ONE / 2 {
        (ONE + v) / 2
    } else {
        (v as u128 * (2 * ONE) as u128 / (ONE + v) as u128) as u64
    }
}

/// 0x4215700: a loan-to-value ratio out of a vote. Zero clears it; other values lie between 0.2 and 1.
pub fn ltv(d: Decimal) -> Result<Option<u64>, Code> {
    let v = fraction(d).ok_or(Code::C4)?;
    if v == 0 {
        return Ok(None);
    }
    if v > ONE || to_f64(v) < 0.2 {
        return Err(Code::C4);
    }
    if to_f64(upper(v)) >= 0.2 {
        Ok(Some(v))
    } else {
        Err(Code::C4)
    }
}

pub struct RawCurve {
    pub base: Unchecked<String>,
    pub max: Unchecked<String>,
    pub kink: Unchecked<String>,
    pub optimal: Unchecked<String>,
}

pub struct Curve {
    pub base: u64,
    pub max: u64,
    pub kink: u64,
    pub optimal: u64,
}

const REFUSED: Error = Error::E241(Code::C12);

impl Curve {
    fn check(&self) -> Result<(), Code> {
        if self.optimal > ONE {
            return Err(Code::C12);
        }
        if self.base > self.kink || self.kink > self.max {
            return Err(Code::C12);
        }
        Ok(())
    }
}

/// 0x4493270: four fractions as text.
pub fn rate_curve(raw: RawCurve) -> Result<Curve, Error> {
    let RawCurve { base, max, kink, optimal } = raw;
    let base = fraction(parse_decimal(base.get()?)?).ok_or(REFUSED)?;
    let max = fraction(parse_decimal(max.get()?)?).ok_or(REFUSED)?;
    let kink = fraction(parse_decimal(kink.get()?)?).ok_or(REFUSED)?;
    let optimal = fraction(parse_decimal(optimal.get()?)?).ok_or(REFUSED)?;
    let curve = Curve { base, max, kink, optimal };
    curve.check()?;
    Ok(curve)
}
