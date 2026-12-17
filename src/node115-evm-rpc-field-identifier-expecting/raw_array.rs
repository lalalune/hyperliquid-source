//! Raw JSON array subset reached from buffered error data on node #115.
#![forbid(unsafe_code)]
#[path = "raw_json.rs"]
pub mod raw;
use raw::{visitor::data::Data, Cursor, ParseError};

/// 0x1705620 leaves the closing bracket for the caller.
#[inline(never)]
pub(crate) fn next(cursor: &mut Cursor<'_>, first: &mut bool) -> Result<bool, ParseError> {
    match cursor.peek() {
        None => return Err(cursor.at_next(2)),
        Some(b']') => return Ok(false),
        Some(_) if *first => {
            *first = false;
            return Ok(true);
        }
        Some(b',') => cursor.pos += 1,
        _ => return Err(cursor.at_next(7)),
    }
    match cursor.peek() {
        Some(b']') => Err(cursor.at_next(21)),
        None => Err(cursor.at_next(5)),
        _ => Ok(true),
    }
}

type Scalar = fn(&mut Cursor<'_>) -> Result<Data, ParseError>;

fn value(scalar: Scalar, cursor: &mut Cursor<'_>, remaining: u8) -> Result<Data, ParseError> {
    if cursor.peek() != Some(b'[') {
        return scalar(cursor);
    }
    if remaining == 1 {
        return Err(cursor.at_next(24));
    }
    cursor.pos += 1;
    let mut first = true;
    let mut values = Vec::new();
    while next(cursor, &mut first)? {
        values.push(value(scalar, cursor, remaining - 1)?);
    }
    // Only the successful terminator path continues parsing this cursor.
    cursor.pos += 1;
    Ok(Data::Array(values))
}

pub fn parse(text: &str) -> Result<Data, ParseError> {
    parse_with(text, |cursor| cursor.literal())
}

pub fn parse_with(text: &str, scalar: Scalar) -> Result<Data, ParseError> {
    let mut cursor = Cursor::new(text);
    let parsed = value(scalar, &mut cursor, 128)?;
    cursor.finish(parsed)
}
