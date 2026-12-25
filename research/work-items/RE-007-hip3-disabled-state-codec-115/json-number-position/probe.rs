use codec::{
    read_positioned_number, DiagnosticError::Payload, DisabledState, UnitDiagnostic::NumberStart,
};
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let hex = line.unwrap();
        let raw: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let s = std::str::from_utf8(&raw).unwrap();
        let mut n = s.find('{').unwrap();
        let Err(Payload(NumberStart { negative })) =
            DisabledState::read_json_diagnostic(s, &mut n, &mut Some(3))
        else {
            panic!()
        };
        match read_positioned_number(s, &mut n, negative) {
            Ok(_) => println!("ok {n}"),
            Err(e) => println!("{} {} {} {n}", e.code, e.line, e.column),
        }
    }
}
