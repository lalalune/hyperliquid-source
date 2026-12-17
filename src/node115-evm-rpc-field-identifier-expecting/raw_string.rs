//! Strict string path selected by 0x1701457 on node #115.
#![forbid(unsafe_code)]
#[path = "raw_number.rs"]
pub mod numbers;
pub use numbers::raw;
use raw::{visitor::data::Data, Cursor, ParseError, ParseError::Syntax};

pub fn parse(text: &str) -> Result<Data, ParseError> {
    numbers::arrays::parse_with(text, scalar)
}

pub fn scalar(c: &mut Cursor<'_>) -> Result<Data, ParseError> {
    if c.peek() == Some(b'"') {
        quoted(c).map(Data::String)
    } else {
        numbers::scalar(c)
    }
}

fn take(c: &mut Cursor<'_>) -> Result<u8, ParseError> {
    let byte = *c.bytes.get(c.pos).ok_or(Syntax(4, c.pos))?;
    c.pos += 1;
    Ok(byte)
}

// 0x5c571d0 consumes the entire group before checking any nibble.
#[inline(never)]
fn unit(c: &mut Cursor<'_>) -> Result<u16, ParseError> {
    let Some(bytes) = c.bytes[c.pos..].get(..4) else {
        c.pos = c.bytes.len();
        return Err(Syntax(4, c.pos));
    };
    c.pos += 4;
    bytes.iter().try_fold(0u16, |acc, &byte| {
        let digit = char::from(byte).to_digit(16).ok_or(Syntax(12, c.pos))?;
        Ok(acc * 16 + digit as u16)
    })
}

fn unicode(c: &mut Cursor<'_>) -> Result<char, ParseError> {
    let first = unit(c)?;
    let point = if (0xd800..=0xdbff).contains(&first) {
        if take(c)? != b'\\' || take(c)? != b'u' {
            return Err(Syntax(23, c.pos));
        }
        let low = unit(c)?;
        if !(0xdc00..=0xdfff).contains(&low) {
            return Err(Syntax(20, c.pos));
        }
        0x10000 + u32::from(first - 0xd800) * 1024 + u32::from(low - 0xdc00)
    } else {
        u32::from(first)
    };
    char::from_u32(point).ok_or(Syntax(20, c.pos))
}

/// Called at an opening quote in a UTF-8 input. Runs end at ASCII boundaries.
#[inline(never)]
pub(crate) fn quoted(c: &mut Cursor<'_>) -> Result<String, ParseError> {
    c.pos += 1;
    let mut text = String::new();
    loop {
        let start = c.pos;
        while matches!(c.bytes.get(c.pos), Some(&b) if b >= 32 && b != b'"' && b != b'\\') {
            c.pos += 1;
        }
        text.push_str(std::str::from_utf8(&c.bytes[start..c.pos]).expect("UTF-8 run"));
        match take(c)? {
            b'"' => return Ok(text),
            b'\\' => text.push(match take(c)? {
                b @ (b'"' | b'/' | b'\\') => char::from(b),
                b'b' => '\x08',
                b'f' => '\x0c',
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'u' => unicode(c)?,
                _ => return Err(Syntax(12, c.pos)),
            }),
            _ => return Err(Syntax(16, c.pos)),
        }
    }
}
