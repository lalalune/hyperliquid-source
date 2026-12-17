use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let header: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        println!(
            "{:?}",
            position_input::initialize(header.try_into().unwrap())
        );
    }
}
