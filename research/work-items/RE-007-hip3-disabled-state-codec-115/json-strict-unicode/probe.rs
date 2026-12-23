use codec::{DisabledState, KeyError, StringError, SurrogateError};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut i = 1;
        let result =
            DisabledState::read_json_key_utf8(std::str::from_utf8(&input).unwrap(), &mut i);
        match result {
            Ok(state) => println!("{i} ok{}", state as u8),
            Err(e) => {
                let status = match e.error {
                    KeyError::Unknown(x) => {
                        x.0.as_bytes()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    }
                    KeyError::String(StringError::Eof) => "4".into(),
                    KeyError::String(StringError::Control) => "16".into(),
                    KeyError::String(StringError::InvalidEscape) => "12".into(),
                    KeyError::String(StringError::Unicode(e)) => match e {
                        SurrogateError::UnpairedLowOrInvalidPair => "20".into(),
                        SurrogateError::MissingSecondEscape => "23".into(),
                    },
                    _ => panic!("unexpected key syntax"),
                };
                println!("{i} {} {} {status}", e.line, e.column);
            }
        }
    }
}
