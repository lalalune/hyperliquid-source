//! Fresh, present storage values. No database or node execution.
#[allow(dead_code)]
mod storage_result;
#[allow(dead_code)]
#[path = "string_cursor.rs"]
mod string_cursor;

use storage_result::Present;
use string_cursor::Failure;

/// Append standard padded Base64 directly to the diagnostic.
fn with_context(mut message: String, input: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    message.push_str(": ");
    let mut bits = 0u16;
    let mut pending = 0;
    for &byte in input {
        bits = (bits << 8) | u16::from(byte);
        pending += 8;
        while pending >= 6 {
            pending -= 6;
            message.push(DIGITS[usize::from((bits >> pending) & 63)] as char);
        }
    }
    if pending != 0 {
        message.push(DIGITS[usize::from((bits << (6 - pending)) & 63)] as char);
        message.push_str(if pending == 2 { "==" } else { "=" });
    }
    message
}

/// None marks an unmodeled marker, never a missing database row.
pub fn present(input: &[u8]) -> Option<Present> {
    let mut cursor = input;
    match string_cursor::read_string(&mut cursor) {
        None => storage_result::present(input),
        Some(Ok(word)) => Some(Present::Word(word)),
        Some(Err(failure)) => {
            let reason = match failure {
                Failure::Length => {
                    "IO error while reading data: failed to fill whole buffer".into()
                }
                Failure::Payload => "IO error while reading data: unexpected end of file".into(),
                Failure::Visitor(text) => text,
                Failure::MissingMarker => return storage_result::present(input),
            };
            Some(Present::Error {
                kind: 4,
                message: with_context(reason, input),
            })
        }
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let hex = line.unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match present(&bytes) {
            None => println!("outside"),
            Some(Present::Word(word)) => println!("1|{word:?}"),
            Some(Present::Error { kind, message }) => println!("2|{kind}|{message}"),
        }
    }
}
