use codec::{DisabledState, KeyError};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mut rest = bytes.as_slice();
        let result = DisabledState::read_json_key(&mut rest, |s| {
            let Some(n) = s.iter().position(|&b| b == b'"') else {
                *s = &[];
                return Err(());
            };
            let name = &s[..n];
            *s = &s[n + 1..];
            std::str::from_utf8(name).map_err(|_| ())
        });
        let status = match result {
            Ok(state) => format!("ok{}", state as u8),
            Err(KeyError::Eof) => "err3".into(),
            Err(KeyError::ClosingBrace) => "err10".into(),
            Err(KeyError::ExpectedQuote) => "err17".into(),
            Err(KeyError::ExpectedColon) => "err6".into(),
            Err(KeyError::Unknown(_)) => "unknown".into(),
            Err(KeyError::String(())) => "decoder".into(),
        };
        println!("{status} {}", bytes.len() - rest.len());
    }
}
