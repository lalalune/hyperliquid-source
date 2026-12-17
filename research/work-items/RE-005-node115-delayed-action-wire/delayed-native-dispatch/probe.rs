use std::io::{self, BufRead};
use wire::{encode_delayed_record, ContainerMode};

fn decode(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let p: Vec<_> = line.split(' ').collect();
        let mode = if p[0] == "1" {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        match encode_delayed_record(
            mode,
            p[1] == "1",
            &decode(p[2]),
            p[3].parse().unwrap(),
            &decode(p[4]),
        ) {
            None => println!("rejected"),
            Some(out) => {
                for b in out {
                    print!("{b:02x}");
                }
                println!();
            }
        }
    }
}
