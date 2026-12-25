use node115_modify_window_admission::admission::begin_transfer;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let [mut state, mut row, a, b, c, d]: [u64; 6] = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut result = [0xa5; 16];
        let done = begin_transfer(&mut state, || &mut row, [a, b], [c, d], &mut result);
        println!(
            "{state} {row} {} {:032x}",
            u8::from(done),
            u128::from_be_bytes(result)
        );
    }
}
