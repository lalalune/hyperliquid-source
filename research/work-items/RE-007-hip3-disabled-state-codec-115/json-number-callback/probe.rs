use codec::{
    diagnose_unit_number, DiagnosticError::Payload, DisabledState, NumberDiagnostic,
    UnitDiagnostic::NumberStart,
};
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let hex = line.unwrap();
        let prior = hex.starts_with("31");
        let hex = &hex[2..];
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
        let mut calls = 0;
        let result = diagnose_unit_number(s, &mut n, negative, |kind, bits| {
            calls += 1;
            NumberDiagnostic {
                error: (kind as u8, bits),
                line: if prior { 17 } else { 0 },
                column: 81,
            }
        });
        match result {
            Ok(d) => println!(
                "{calls} {} {} {} {} {n}",
                d.error.0, d.error.1, d.line, d.column
            ),
            Err(e) => println!("{calls} 0 {} {} {} {n}", e.code, e.line, e.column),
        }
    }
}
