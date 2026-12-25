// MIT. Standalone model of the resolver's two written words and poll continuation.
use std::io::{self, BufRead};

fn resolve(stored_tip: u64) -> [u64; 2] {
    [3, stored_tip]
}

fn range([kind, last]: [u64; 2], requested: u64) -> Option<(u64, u64)> {
    assert_eq!(kind, 3);
    let end = last.checked_add(1)?;
    let start = end.saturating_sub(requested);
    Some((start, end - start))
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (tip, count) = line.split_once(' ').unwrap();
        let pair = resolve(tip.parse().unwrap());
        match range(pair, count.parse().unwrap()) {
            Some((start, len)) => println!("{} {} {start} {len}", pair[0], pair[1]),
            None => println!("{} {} wrap", pair[0], pair[1]),
        }
    }
}
