// MIT. Fixed-point part only, after metadata and price validation.
#![forbid(unsafe_code)]
use std::io::{self, BufRead};

// Half-open interval of sub-lot amounts rejected by valuation alone.
// A pair of equal endpoints denotes an empty interval.
pub fn rejected(lot: u64, mid: u64, limit: u64) -> (u64, u64) {
    assert!(lot > 0 && mid > 0);
    let ceiling = |n: u128| n.div_ceil(mid as u128).min(lot as u128) as u64;
    let end = ceiling(1u128 << 64);
    let start = ceiling((limit as u128 + 1) * lot as u128);
    (start.min(end), end)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let fields = line.unwrap();
        let [lot, bid, ask, limit, amount, held]: [u64; 6] = fields
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mid = bid.midpoint(ask);
        let (lo, hi) = rejected(lot, mid, limit);
        let take = held == 0 && (1..lot).contains(&amount) && !(lo..hi).contains(&amount);
        println!("{lo} {hi} {}", u8::from(take));
    }
}
