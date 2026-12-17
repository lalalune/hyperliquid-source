use node115_cli_validators::{validate_lowercase_bool, validate_u64_decimal};
use std::io::BufRead;
fn main() {
    for row in std::io::stdin().lock().lines() {
        let row = row.unwrap();
        let (kind, hex) = row.split_once(' ').unwrap();
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let result = match kind {
            "u64" => validate_u64_decimal(&input),
            "bool" => validate_lowercase_bool(&input),
            _ => unreachable!(),
        };
        println!("{}", result.err().unwrap_or("ok"));
    }
}
