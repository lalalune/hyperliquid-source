use std::io::{self, BufRead};
use wire::{encode_action_record, encode_delayed_record, ContainerMode};

fn decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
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
        let record = decode(p[2]);
        let pool = decode(p[3]);
        let out = if p[1] == "-" {
            encode_action_record(b"pre", mode, &record, 0x6_0000_0100, &pool)
        } else {
            encode_delayed_record(mode, p[1] == "1", &record, 0x6_0000_0100, &pool)
        };
        match out {
            None => println!("rejected"),
            Some(v) => {
                for x in v {
                    print!("{x:02x}");
                }
                println!();
            }
        }
    }
}
