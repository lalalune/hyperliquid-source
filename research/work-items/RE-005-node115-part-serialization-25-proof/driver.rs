#[path = "../../../src/node115-varint-size-state/round_ref.rs"]
mod round_ref;
use round_ref::{count_round_ref, RoundSizeOverflow::*};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let row: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let mut count = row[0];
        let stop = match count_round_ref(row[1], row[2..].try_into().unwrap(), &mut count) {
            Ok(()) => 10,
            Err(Trailer) => 9,
            Err(Word(i)) => i,
        };
        println!("{stop} {count}");
    }
}
