// SPDX-License-Identifier: MIT
//! Driver: a few callers of the conversion. The binary is built, never run, by verify.py.
use err::{decimal_from_f64, Status};
use rust_decimal::Decimal;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn sum2(x: f64, y: f64) -> Result<Decimal, Status> {
    Ok(decimal_from_f64(x)? + decimal_from_f64(y)?)
}

#[inline(never)]
pub fn mul2(x: f64, y: f64) -> Result<Decimal, Status> {
    Ok(decimal_from_f64(x)? * decimal_from_f64(y)?)
}

fn main() {
    let v = std::env::args().count() as f64;
    let n = sum2(v, 2.0).is_ok() as usize + mul2(v, 0.5).is_ok() as usize;
    std::process::exit((n + err::succeeded(Ok(())) as usize) as i32);
}
