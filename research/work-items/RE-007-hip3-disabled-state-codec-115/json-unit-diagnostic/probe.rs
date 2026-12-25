use codec::{DiagnosticError::*, DisabledState, JsonError::Unit, UnitDiagnostic::*, UnitError::*};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut text = String::from("@{\"Na\": \n");
        for i in (0..line.len()).step_by(2) {
            text.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap() as char);
        }
        let base = text.len() - line.len() / 2;
        let mut n = 1;
        let mut depth = Some(2);
        let code = match DisabledState::read_json_diagnostic(&text, &mut n, &mut depth) {
            Err(Reader(Unit(Eof))) => 5,
            Err(Reader(Unit(InvalidLiteral))) => 9,
            Err(Payload(p)) => match p {
                Boolean(b) => 256 * i32::from(b),
                Map => 11,
                Sequence => 10,
                ExpectedValue => -10,
                NumberStart { negative } => {
                    if negative {
                        -2
                    } else {
                        -1
                    }
                }
                StringStart => -5,
            },
            other => panic!("{other:?}"),
        };
        assert_eq!(depth, Some(2));
        println!("{} {}", code, n - base);
    }
}
