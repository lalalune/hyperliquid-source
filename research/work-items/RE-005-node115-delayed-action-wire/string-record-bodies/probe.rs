use std::io::{self, BufRead};
use wire::{encode_string_record, ContainerMode};

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let parts: Vec<_> = line.split(' ').collect();
        let mode = if parts[0] == "map" {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let output = encode_string_record(
            &decode(parts[1]),
            mode,
            &decode(parts[2]),
            0x7600_0000_0000,
            &decode(parts[3]),
        );
        if let Some(bytes) = output {
            for b in bytes {
                print!("{b:02x}");
            }
        } else {
            print!("rejected");
        }
        println!();
    }
}
