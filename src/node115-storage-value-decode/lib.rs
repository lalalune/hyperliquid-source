//! The accepted byte language of the node 115 storage-value reader.
//!
//! See `RE-001-node115-storage-value-decode`. This is a standalone decoder for
//! supplied database-value bytes, not a database, RPC handler or key-prefix
//! implementation. The convenience decoder collapses rejections. Use
//! `read_binary` for the bin8/16/32 failure cursor and diagnostic.
#![no_std]
#![forbid(unsafe_code)]

pub mod visitor;

use visitor::{Diagnostic, ReadFailure};

/// Read one MessagePack binary word from a fresh reader. Returns None for
/// markers outside this binary-only API, leaving the input untouched.
/// A missing marker, length underflow or payload underflow is a read failure.
/// Complete payloads advance the cursor even if their length is invalid.
pub fn read_binary(input: &mut &[u8]) -> Option<Result<[u64; 4], Diagnostic>> {
    let width = match input.first() {
        None => return Some(Err(Diagnostic::MissingMarker)),
        Some(0xc4) => 1,
        Some(0xc5) => 2,
        Some(0xc6) => 4,
        _ => return None,
    };
    Some(take_payload(input, width).and_then(visitor::visit_word))
}

fn take_payload<'a>(input: &mut &'a [u8], width: usize) -> Result<&'a [u8], Diagnostic> {
    let rest = &input[1..];
    let Some((encoded, payload)) = rest.split_at_checked(width) else {
        *input = &rest[rest.len()..];
        return Err(Diagnostic::Read(ReadFailure::Length));
    };
    *input = payload;
    let length = encoded
        .iter()
        .fold(0usize, |n, &b| (n << 8) | usize::from(b));
    let (value, suffix) = payload
        .split_at_checked(length)
        .ok_or(Diagnostic::Read(ReadFailure::Payload))?;
    *input = suffix;
    Ok(value)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decoded {
    /// Four limbs, least-significant limb first, as in the selected native output.
    pub limbs: [u64; 4],
    /// Bytes consumed by the successful first value. Trailing bytes are permitted.
    pub consumed: usize,
}

/// A local rejection marker, not the native diagnostic error representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidValue;

/// Decode the accepted forms of a fresh storage-value deserializer.
///
/// MessagePack bin8/bin16/bin32 with exactly 32 payload bytes are accepted.
/// String headers with a 32-byte payload are accepted only when that payload
/// is invalid UTF-8: the selected native reader falls back to its byte visitor.
/// Valid UTF-8 strings and all other MessagePack kinds are rejected.
pub fn decode(input: &[u8]) -> Result<Decoded, InvalidValue> {
    let marker = *input.first().ok_or(InvalidValue)?;
    let (length_bytes, string) = match marker {
        0xc4 => (1, false),
        0xc5 => (2, false),
        0xc6 => (4, false),
        0xd9 => (1, true),
        0xda => (2, true),
        0xdb => (4, true),
        _ => return Err(InvalidValue),
    };
    let mut remaining = input;
    let payload = take_payload(&mut remaining, length_bytes).map_err(|_| InvalidValue)?;
    let consumed = input.len() - remaining.len();
    if payload.len() != 32 {
        return Err(InvalidValue);
    }
    if string && core::str::from_utf8(payload).is_ok() {
        return Err(InvalidValue);
    }
    let limbs = visitor::visit_word(payload).map_err(|_| InvalidValue)?;
    Ok(Decoded { limbs, consumed })
}
