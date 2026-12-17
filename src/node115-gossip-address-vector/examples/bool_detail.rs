//! Read raw vector payloads as hex lines, with a 32-unit budget by default.
#[path = "../src/diagnostic.rs"]
mod diagnostic;
use std::io::{self, BufRead};

fn main() {
    let limit = std::env::args().nth(1).map_or(32, |s| s.parse().unwrap());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        assert!(line.is_ascii() && line.len() % 2 == 0);
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let (out, rejected) = diagnostic::decode_detailed(&bytes, Some(limit), 0);
        let status = match rejected {
            Some(flag) => format!("bool:{flag}"),
            None => format!("{:?}", out.result),
        };
        println!(
            "{}|{}|{}",
            status,
            bytes.len() - out.remaining.len(),
            out.charged
        );
    }
}
