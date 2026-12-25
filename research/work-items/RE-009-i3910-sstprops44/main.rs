// MIT. Build against the actual codec, table footer and stored-block verifier.
#![forbid(unsafe_code)]
pub mod block_reader;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let row: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(row.len(), 7);
        let data: Vec<_> = row[6]
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let result = block_reader::block_contents::inspect(
            &data,
            row[2].parse().ok(),
            row[3].parse().unwrap(),
            row[4].parse().unwrap(),
            row[5].parse().unwrap(),
        );
        println!("{} {result}", row[0]);
    }
}
