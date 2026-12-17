#[path = "../../../src/node115-limb-add-family/selected_sum.rs"]
mod selected_sum;
use selected_sum::meets_selected_sum;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(v.len(), 18);
        let words = |i: usize| -> [u64; 4] { v[i..i + 4].try_into().unwrap() };
        let mut scratch = words(0);
        let selector = u128::from(v[16]) | (u128::from(v[17]) << 64);
        let taken = meets_selected_sum(&mut scratch, selector, words(4), words(8), words(12));
        println!(
            "{} {} {} {} {}",
            u8::from(taken),
            scratch[0],
            scratch[1],
            scratch[2],
            scratch[3]
        );
    }
}
