#[allow(dead_code)]
#[path = "../../../../src/node115-abci/src/state/restore.rs"]
mod restore;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (tag, name) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..name.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&name[i..i + 2], 16).unwrap())
            .collect();
        println!(
            "{:?}",
            restore::CheckpointFormat::from_resolution(tag.parse().unwrap(), &bytes)
        );
    }
}
