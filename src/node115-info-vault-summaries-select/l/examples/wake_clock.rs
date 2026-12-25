// SPDX-License-Identifier: MIT
//! Offline RE-012 comparison for a selected waiter, node #115 0x5bb2290..0x5bb2343.
//! Input is a normalized clock reading. The previous deadline is (10, 50).
use std::io::{self, BufRead};

fn advance(deadline: (i64, u32), now: (i64, u32), state: &mut u32) -> Option<(i64, u32)> {
    if now <= deadline {
        return Some(deadline);
    }
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    let nanos = now.1 + x % 1_000_000;
    let seconds = now.0.checked_add(i64::from(nanos / 1_000_000_000))?;
    Some((seconds, nanos % 1_000_000_000))
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let seconds = fields.next().unwrap().parse().unwrap();
        let nanos = fields.next().unwrap().parse().unwrap();
        let mut state = fields.next().unwrap().parse().unwrap();
        assert!(nanos < 1_000_000_000);
        match advance((10, 50), (seconds, nanos), &mut state) {
            Some((s, n)) => println!("{state} {s} {n}"),
            None => println!("{state} overflow"),
        }
    }
}
