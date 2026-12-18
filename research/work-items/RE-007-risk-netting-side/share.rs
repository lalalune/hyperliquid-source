// SPDX-License-Identifier: MIT
#[inline(always)]
fn allocate(amount: i64, part: i64, whole: u64) -> i64 {
    let f = (part as f64 / whole as f64) * amount as f64;
    let low = i64::MIN as f64;
    let high = i64::MAX as f64;
    let checked = if !f.is_finite() {
        Err(None)
    } else if f < low {
        Err(Some(&f))
    } else if f > high {
        Err(Some(&f))
    } else {
        Ok(f)
    };
    let share = match checked {
        Ok(value) => value,
        Err(Some(&value)) => value.clamp(low, high),
        Err(None) => 0.0,
    };
    share as i64
}

#[cfg(probe)]
fn main() {
    use std::io::{self, BufRead, Write};
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let mut next = || args.next().unwrap();
        let amount = next().parse().unwrap();
        let part = next().parse().unwrap();
        let whole = next().parse().unwrap();
        writeln!(out, "{}", allocate(amount, part, whole)).unwrap();
    }
}
