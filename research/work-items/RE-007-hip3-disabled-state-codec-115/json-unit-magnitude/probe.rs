use codec::{
    read_unit_magnitude, DiagnosticError::Payload, DisabledState, UnitDiagnostic::NumberStart,
    UnitMagnitude::*,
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
        let (route, value) = match read_unit_magnitude(&text, &mut n) {
            Eof => ("current", 5),
            InvalidFirstByte => ("current", 13),
            LeadingZero => ("peek", 13),
            Short(x) => ("short", x),
            Long(x) => ("long", x),
        };
        println!("{} {} {} {}", u8::from(!negative), route, value, n - base);
    }
}
