use liquidity_work_record::work_record;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        for word in work_record(words.try_into().unwrap()) {
            print!("{word} ");
        }
        println!();
    }
}
