//! Numeric tokens in the #115 RPC error RawValue visitor.
#![forbid(unsafe_code)]
#[path = "raw_array.rs"]
pub mod arrays;
pub use arrays::raw;
use raw::{visitor::data::Data, Cursor, ParseError};

pub fn parse(text: &str) -> Result<Data, ParseError> {
    arrays::parse_with(text, scalar)
}

pub fn scalar(c: &mut Cursor<'_>) -> Result<Data, ParseError> {
    let negative = match c.peek() {
        Some(b'-') => {
            c.pos += 1;
            true
        }
        Some(b'0'..=b'9') => false,
        _ => return c.literal(),
    };
    integer(c, negative)
}

// 0x1700040 keeps the longest prefix fitting u64. The overflow
// continuation counts remaining digits without rounding the prefix.
#[inline(never)]
fn integer(c: &mut Cursor<'_>, negative: bool) -> Result<Data, ParseError> {
    let first = *c.bytes.get(c.pos).ok_or(ParseError::Syntax(5, c.pos))?;
    c.pos += 1;
    if !first.is_ascii_digit() {
        return Err(ParseError::Syntax(13, c.pos));
    }
    let mut magnitude = u64::from(first - b'0');
    let mut skipped = 0i32;
    while let Some(&digit @ b'0'..=b'9') = c.bytes.get(c.pos) {
        if magnitude == 0 {
            return Err(c.at_next(13));
        }
        c.pos += 1;
        match magnitude
            .checked_mul(10)
            .and_then(|x| x.checked_add(u64::from(digit - b'0')))
        {
            Some(n) if skipped == 0 => magnitude = n,
            _ => skipped = skipped.saturating_add(1),
        }
    }
    if matches!(c.bytes.get(c.pos), Some(b'.' | b'e' | b'E')) {
        return decimal(c, magnitude, skipped, negative);
    }
    if skipped != 0 {
        return scaled(magnitude, skipped, negative, c.pos);
    }
    if !negative {
        return Ok(Data::Positive(magnitude));
    }
    let signed = (magnitude as i64).wrapping_neg();
    Ok(if signed < 0 {
        Data::Negative(signed)
    } else {
        Data::Float(-(magnitude as f64))
    })
}

// Only digits incorporated in the significand move the decimal point.
// Once a digit fails to fit, even a smaller subsequent digit is discarded.
fn decimal(
    c: &mut Cursor<'_>,
    mut n: u64,
    mut shift: i32,
    negative: bool,
) -> Result<Data, ParseError> {
    if c.bytes.get(c.pos) == Some(&b'.') {
        c.pos += 1;
        match c.bytes.get(c.pos) {
            None => return Err(ParseError::Syntax(5, c.pos)),
            Some(b'0'..=b'9') => (),
            _ => return Err(c.at_next(13)),
        }
        // 0x5c50ee0 tests the first fractional digit even after integer overflow.
        let mut full = false;
        while let Some(&d @ b'0'..=b'9') = c.bytes.get(c.pos) {
            c.pos += 1;
            if !full {
                if let Some(v) = n
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(d - b'0')))
                {
                    n = v;
                    shift = shift.saturating_sub(1);
                } else {
                    full = true;
                }
            }
        }
    }
    if matches!(c.bytes.get(c.pos), Some(b'e' | b'E')) {
        return exponent(c, n, shift, negative);
    }
    scaled(n, shift, negative, c.pos)
}

// 0x1700420 and the overflow continuation at 0x5c525c0.
#[inline(never)]
fn exponent(c: &mut Cursor<'_>, n: u64, shift: i32, negative: bool) -> Result<Data, ParseError> {
    c.pos += 1;
    let down = c.bytes.get(c.pos) == Some(&b'-');
    if down || c.bytes.get(c.pos) == Some(&b'+') {
        c.pos += 1;
    }
    let start = c.pos;
    let mut power = 0i32;
    while let Some(&d @ b'0'..=b'9') = c.bytes.get(c.pos) {
        c.pos += 1;
        let Some(next) = power
            .checked_mul(10)
            .and_then(|p| p.checked_add(i32::from(d - b'0')))
        else {
            if !down && n != 0 {
                return Err(ParseError::Syntax(14, c.pos));
            }
            while matches!(c.bytes.get(c.pos), Some(b'0'..=b'9')) {
                c.pos += 1;
            }
            return Ok(Data::Float(if negative { -0.0 } else { 0.0 }));
        };
        power = next;
    }
    if start == c.pos {
        return Err(if start == c.bytes.len() {
            ParseError::Syntax(5, start)
        } else {
            c.at_next(13)
        });
    }
    let combined = if down {
        shift.saturating_sub(power)
    } else {
        shift.saturating_add(power)
    };
    scaled(n, combined, negative, c.pos)
}

fn scaled(
    magnitude: u64,
    mut exponent: i32,
    negative: bool,
    pos: usize,
) -> Result<Data, ParseError> {
    let mut value = magnitude as f64;
    while exponent < -308 && value != 0.0 {
        value /= 1e308;
        exponent += 308;
    }
    if value != 0.0 {
        if exponent > 308 {
            return Err(ParseError::Syntax(14, pos));
        }
        let power: f64 = format!("1e{}", exponent.unsigned_abs()).parse().unwrap();
        if exponent < 0 {
            value /= power;
        } else {
            value *= power;
        }
        if value.is_infinite() {
            return Err(ParseError::Syntax(14, pos));
        }
    }
    Ok(Data::Float(if negative { -value } else { value }))
}
