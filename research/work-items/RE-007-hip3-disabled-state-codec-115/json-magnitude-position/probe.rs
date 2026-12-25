use codec::{
    read_positioned_magnitude, DiagnosticError::Payload, DisabledState, UnitDiagnostic::NumberStart,
};
use std::io::{self, BufRead};
fn main() {
    for line in std::io::stdin().lock().lines() {
        let hex = line.unwrap();
        let raw: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let s = std::str::from_utf8(&raw).unwrap();
        let mut n = s.find('{').unwrap();
        assert!(matches!(
            DisabledState::read_json_diagnostic(s, &mut n, &mut Some(3)),
            Err(Payload(NumberStart { .. }))
        ));
        match read_positioned_magnitude(s, &mut n) {
            Ok(_) => println!("ok {n}"),
            Err(e) => println!("{} {} {} {n}", e.code, e.line, e.column),
        }
    }
}
