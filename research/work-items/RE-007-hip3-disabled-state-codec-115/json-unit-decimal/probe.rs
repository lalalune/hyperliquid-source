use codec::{
    read_unit_number, DiagnosticError::Payload, DisabledState, UnitDiagnostic::NumberStart,
    UnitNumber::*,
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut text = String::from("@{\"Na\": \n");
        let base = text.len();
        for i in (0..line.len()).step_by(2) {
            text.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap() as char);
        }
        let mut n = 1;
        let mut depth = Some(2);
        let Err(Payload(NumberStart { negative })) =
            DisabledState::read_json_diagnostic(&text, &mut n, &mut depth)
        else {
            panic!()
        };
        assert_eq!(depth, Some(2));
        let (tag, value, scale) = match read_unit_number(&text, &mut n, negative) {
            Float(x) => (0, x, 0),
            Unsigned(x) => (1, x, 0),
            Signed(x) => (2, x as u64, 0),
            Eof => (3, 5, 0),
            Invalid => (3, 13, 0),
            Exponent { significand, scale } => (4, significand, scale),
            _ => panic!(),
        };
        println!("{tag} {value} {scale} {}", n - base);
    }
}
