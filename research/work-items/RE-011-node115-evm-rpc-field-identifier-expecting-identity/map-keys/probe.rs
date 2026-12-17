#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/keys.rs"]
mod keys;
use keys::{Key, Schema::*};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split(' ');
        let tag = parts.next().unwrap().parse().unwrap();
        let byte = parts.next().unwrap().parse().unwrap();
        let word = parts.next().unwrap().parse().unwrap();
        let raw = parts.next().unwrap();
        let bytes: Vec<_> = (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect();
        let k = Key {
            tag,
            byte,
            word,
            bytes: &bytes,
        };
        println!(
            "{:?} {:?} {:?}",
            Success.identify(k),
            Failure.identify(k),
            ErrorBody.identify(k)
        );
    }
}
