use node115_raw_response_translation::member::{Member, after_value, first};
use std::{
    borrow::Cow,
    io::{self, BufRead},
};

fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let (mode, hex) = row.split_once(' ').unwrap();
        let buf: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let out = if mode == "first" {
            first(&buf)
        } else {
            after_value(&buf, mode.parse().unwrap())
        };
        match out {
            Member::Value { key, cursor } => {
                let tag = if matches!(key, Cow::Borrowed(_)) {
                    13
                } else {
                    12
                };
                print!("{tag} {cursor} ");
                for byte in key.iter() {
                    print!("{byte:02x}");
                }
                println!();
            }
            _ => println!("{out:?}"),
        }
    }
}
