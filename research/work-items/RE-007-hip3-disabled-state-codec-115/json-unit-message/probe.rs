use codec::{DiagnosticError::Payload, DisabledState};
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let s = line.unwrap();
        let mut cursor = 0;
        let result = DisabledState::read_json_diagnostic(&s, &mut cursor, &mut Some(3));
        let message = match result {
            Err(Payload(d)) => d.invalid_type_message(),
            _ => None,
        };
        println!("{cursor} {}", message.unwrap_or("-"));
    }
}
