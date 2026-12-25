#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{DateOverflow, drain_dated_credits, shift_credit_date};
use std::collections::VecDeque;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split_whitespace();
        let date = parts.next().unwrap().parse().unwrap();
        let delta = parts.next().unwrap().parse().unwrap();
        println!("{}", shift_credit_date(date, delta).unwrap_or(0));
    }
    // Last date too early even for two entries, then exact minimum.
    let min = 0x8000201a;
    let mut entries = VecDeque::from([(min, 3), (min, 7)]);
    let mut pending = 11;
    assert_eq!(
        drain_dated_credits(8, 2, &mut pending, &mut entries, || panic!()),
        Err(DateOverflow)
    );
    assert_eq!((entries.len(), pending), (2, 11));
    entries[1].0 += 16;
    entries.push_back((min + 32, 9));
    assert_eq!(
        drain_dated_credits(8, 2, &mut pending, &mut entries, || panic!()),
        Ok(Some((8, 21)))
    );
    assert_eq!((entries.len(), pending), (1, 0));
}
