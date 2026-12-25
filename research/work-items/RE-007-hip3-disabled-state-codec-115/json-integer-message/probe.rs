use codec::{
    diagnose_unit_number, DiagnosticError::Payload, DisabledState, NumberDiagnostic,
    UnitDiagnostic::NumberStart,
};
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let s = line.unwrap();
        let mut n = 0;
        let Err(Payload(NumberStart { negative })) =
            DisabledState::read_json_diagnostic(&s, &mut n, &mut Some(2))
        else {
            panic!()
        };
        match diagnose_unit_number(&s, &mut n, negative, |kind, bits| NumberDiagnostic {
            error: kind.integer_type_message(bits).map(|m| m.to_string()),
            line: 0,
            column: 0,
        }) {
            Ok(d) => println!("{n} {}", d.error.as_deref().unwrap_or("float")),
            Err(e) => println!("{n} error {}", e.code),
        }
    }
}
