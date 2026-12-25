use codec::{read_json_hex_unit, HexError};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut rest = input.as_slice();
        let result = match read_json_hex_unit(&mut rest) {
            Ok(value) => i32::from(value),
            Err(HexError::Eof) => -4,
            Err(HexError::InvalidEscape) => -12,
        };
        println!("{} {result}", input.len() - rest.len());
    }
}
