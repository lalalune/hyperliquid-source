use std::io::{self, BufRead};
use wire::{encode_body, ContainerMode, FourFieldAction};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mode = if mode == "map" {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        for b in encode_body(&[], mode, FourFieldAction::from_record(&bytes).unwrap()) {
            print!("{b:02x}");
        }
        println!();
    }
}
