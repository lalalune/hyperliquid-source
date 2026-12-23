use codec::{read_json_unit, UnitError::*};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let s = line.unwrap();
        let data: Vec<_> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        let mut r = &data[..];
        let code = match read_json_unit(&mut r) {
            Ok(()) => 0,
            Err(Eof) => 5,
            Err(InvalidLiteral) => 9,
            Err(OtherType) => -1,
        };
        println!("{} {}", code, data.len() - r.len());
    }
}
