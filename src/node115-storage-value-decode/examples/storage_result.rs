//! Offline storage result adapter for synthetic MessagePack binary values.
//! No database access. The error context includes the entire original value.
use node115_storage_value_decode::{
    read_binary,
    visitor::{Diagnostic, ReadFailure},
};
use std::fmt::{self, Display};

#[derive(Debug, PartialEq)]
pub enum Present {
    Word([u64; 4]),
    Error { kind: u64, message: String },
}

struct Reason(Diagnostic);

impl Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Diagnostic::MissingMarker => {
                f.write_str("IO error while reading marker: failed to fill whole buffer")
            }
            Diagnostic::Read(ReadFailure::Length) => {
                f.write_str("IO error while reading data: failed to fill whole buffer")
            }
            Diagnostic::Read(ReadFailure::Payload) => {
                f.write_str("IO error while reading data: unexpected end of file")
            }
            Diagnostic::InvalidLength(text) => f.write_str(text),
        }
    }
}

struct Encoded(String);

impl Display for Encoded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

fn context(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in bytes.chunks(3) {
        let mut block = [0; 4];
        block[1..=group.len()].copy_from_slice(group);
        let bits = u32::from_be_bytes(block);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if index > group.len() {
                '='
            } else {
                TABLE[((bits >> shift) & 63) as usize] as char
            });
        }
    }
    out
}

/// None means outside this adapter's marker domain, never database absence.
pub fn present(input: &[u8]) -> Option<Present> {
    let mut cursor = input;
    Some(match read_binary(&mut cursor)? {
        Ok(word) => Present::Word(word),
        Err(error) => Present::Error {
            kind: 4,
            message: format!("{}: {}", Reason(error), Encoded(context(input))),
        },
    })
}

fn main() {
    for marker in [0xc4, 0xc5, 0xc6] {
        let width = 1 << (marker - 0xc4);
        for n in 0..=65u32 {
            let mut bytes = vec![marker];
            bytes.extend_from_slice(&n.to_be_bytes()[4 - width..]);
            bytes.extend((0..n).map(|i| (i * 131 + 251) as u8));
            bytes.extend([255, 254]);
            emit(&bytes);
            if n > 0 {
                emit(&bytes[..bytes.len() - 3]);
            }
        }
        for size in 1..=width {
            emit(&[marker, 0xff, 0xee, 0xdd][..size]);
        }
    }
    emit(&[]);
    assert_eq!(present(&[0xc0]), None);
}

fn emit(bytes: &[u8]) {
    for b in bytes {
        print!("{b:02x}");
    }
    match present(bytes).unwrap() {
        Present::Word(word) => println!("|1|{word:?}"),
        Present::Error { kind, message } => println!("|2|{kind}|{message}"),
    }
}
