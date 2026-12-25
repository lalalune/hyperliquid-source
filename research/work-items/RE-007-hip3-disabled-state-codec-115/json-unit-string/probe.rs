use codec::{
    read_json_unit_string, DiagnosticError, DisabledState, KeyError, StringError, UnitDiagnostic,
};
use std::{
    borrow::Cow,
    io::{self, BufRead},
};
fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let doc = std::str::from_utf8(&bytes).unwrap();
        let mut pos = 0;
        let mut depth = Some(2);
        assert_eq!(
            DisabledState::read_json_diagnostic(doc, &mut pos, &mut depth),
            Err(DiagnosticError::Payload(UnitDiagnostic::StringStart))
        );
        assert_eq!(depth, Some(2));
        match read_json_unit_string(doc, &mut pos) {
            Ok(text) => {
                let tag = u8::from(matches!(text, Cow::Owned(_)));
                let data = text.bytes().map(|x| format!("{x:02x}")).collect::<String>();
                println!("{pos} {tag}:{data}");
            }
            Err(e) => {
                let status = match e.error {
                    KeyError::String(StringError::Eof) => 4,
                    KeyError::String(StringError::Control) => 16,
                    KeyError::String(StringError::InvalidEscape) => 12,
                    _ => panic!(),
                };
                println!("{pos} 2:{status}:{}:{}", e.line, e.column);
            }
        }
    }
}
