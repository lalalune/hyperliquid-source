use node115_bole_reserve_reply::{RequestError::*, parse_request};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_ascii_whitespace();
        let gas = fields.next().unwrap().parse().unwrap();
        let count = fields.next().unwrap().parse().unwrap();
        let hex = fields.next().unwrap_or("");
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match parse_request(&input, gas, count) {
            Ok(r) => println!("ok {} {}", r.token, r.first_charge),
            Err(OutOfGas) => println!("gas"),
            Err(InvalidInput) => println!("invalid"),
            Err(UnknownToken(i)) => println!("range {i}"),
        }
    }
}
