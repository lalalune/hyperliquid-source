use ring::{ElementStride::*, SequenceInput};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (size, data) = line.split_once(' ').unwrap();
        let stride = match size {
            "32" => Bytes32,
            "48" => Bytes48,
            "104" => Bytes104,
            _ => panic!("unexpected stride"),
        };
        let words: Vec<u64> = data.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let record = match words.len() {
            5 => SequenceInput::Ring(words.try_into().unwrap()),
            9 => SequenceInput::Tree(words.try_into().unwrap()),
            _ => panic!("unexpected record"),
        };
        match record.direct_header_len(stride) {
            Some(n) => println!("{n}"),
            None => println!("buffer"),
        }
    }
}
