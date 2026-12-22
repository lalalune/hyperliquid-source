#[path = "../../../src/node115-fees/src/rate_error.rs"]
mod rate_error;
#[path = "../../../src/node115-fees/src/rate_map.rs"]
mod rate_map;
use rate_map::FeeRateMap;
use std::io::{self, BufRead};

// Restricted to a binary object or a nonempty tracker fixarray starting with one.
fn decode(input: &[u8]) -> (usize, u16, String) {
    let nested = matches!(input[0], 0x91..=0x9f);
    let start = usize::from(nested);
    let depth = 64 - u16::from(nested);
    let width = match input[start] {
        0xc4 => 1,
        0xc5 => 2,
        0xc6 => 4,
        _ => unreachable!(),
    };
    let header = start + 1 + width;
    if input.len() < header {
        return (input.len(), depth, "short-header".into());
    }
    let size = input[start + 1..header]
        .iter()
        .fold(0usize, |n, &b| (n << 8) | b as usize);
    if input.len() - header < size {
        return (header, depth, "short-body".into());
    }
    let error = match (size, nested) {
        (0, true) => "invalid length 0, expected struct FeeSchedule with 8 elements".into(),
        (0, false) => "invalid length 0, expected struct FeeTracker with 10 elements".into(),
        (_, true) => FeeRateMap::try_from(input[header]).unwrap_err(),
        (_, false) => format!(
            "invalid type: integer `{}`, expected struct FeeSchedule",
            input[header]
        ),
    };
    (header + size, depth, error)
}
fn main() {
    for line in io::stdin().lock().lines() {
        let s = line.unwrap();
        let bytes: Vec<_> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        let (used, depth, msg) = decode(&bytes);
        println!("{used} {depth} {msg}");
    }
}
