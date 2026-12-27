// SPDX-License-Identifier: MIT
#![crate_type = "lib"]
extern crate dec;
use dec::{parse_decimal, Error};
pub enum Mode {
    E,
    A,
    D,
}
pub struct Change<T> {
    pub n: Option<u64>,
    pub r: Option<T>,
    pub k: Option<bool>,
    pub c: Option<bool>,
    pub m: Option<Mode>,
}
#[no_mangle]
pub fn check(input: Change<String>) -> Result<Change<f64>, Error> {
    let Change { m, n, r, k, c } = input;
    let n = n.map(interval).transpose()?;
    let r = r.as_deref().map(|s| number(short(s)?)).transpose()?;
    if let Some(v) = r {
        if v < 0. || v >= 1. {
            return Err(Error::Range);
        }
    }
    Ok(Change { n, r, k, c, m })
}
fn interval(x: u64) -> Result<u64, Error> {
    if x < u64::MAX / 20 {
        Ok(x)
    } else {
        Err(Error::Interval(x))
    }
}
fn short(s: &str) -> Result<&str, Error> {
    if s.len() > 100 {
        return Err(Error::TooLong);
    }
    Ok(s)
}
pub fn number(s: &str) -> Result<f64, Error> {
    parse_decimal(s)?.to_f64().ok_or(Error::NotANumber)
}
// Emit shared Error drop glue, also used by eager ok_or on success.
#[cfg(shared_drop)]
pub fn release(e: Error) {
    drop(e)
}
