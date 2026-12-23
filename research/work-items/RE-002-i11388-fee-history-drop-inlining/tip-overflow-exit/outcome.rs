// MIT. Post-admission boundary of the #115 fee-history poll.
use std::io::{self, BufRead};

fn select(tag: u32, explicit: u64, stored: u64, requested: u64, capacity: u64) -> String {
    let mut count = requested.min(5);
    if tag == 4 {
        count = count.saturating_sub(1);
    }
    let lookup = tag != 5;
    let height = if lookup { stored } else { explicit };
    let resolver_calls = u8::from(lookup);
    match height.checked_add(1) {
        Some(end) => {
            let len = count.min(end);
            format!("{resolver_calls} range {} {len}", end - len)
        }
        None => {
            let release = match capacity {
                0 | 0x8000_0000_0000_0000 => 0,
                n => n * 8,
            };
            format!("{resolver_calls} error 9 {release}")
        }
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [tag, explicit, stored, count, capacity] = std::array::from_fn(|_| fields.next().unwrap());
        println!("{}", select(tag as u32, explicit, stored, count, capacity));
    }
}
