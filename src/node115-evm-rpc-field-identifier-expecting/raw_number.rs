//! Integer tokens in the #115 RPC error RawValue visitor.
#![forbid(unsafe_code)]
#[path = "raw_array.rs"]
pub mod arrays;
pub use arrays::raw;
use raw::{visitor::data::Data, Cursor, ParseError};

pub fn parse(text: &str) -> Result<Data, ParseError> {
    arrays::parse_with(text, |c| {
        let negative = match c.peek() {
            Some(b'-') => {
                c.pos += 1;
                true
            }
            Some(b'0'..=b'9') => false,
            _ => return c.literal(),
        };
        integer(c, negative)
    })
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
    let mut skipped = 0;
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
            _ => skipped += 1,
        }
    }
    if matches!(c.bytes.get(c.pos), Some(b'.' | b'e' | b'E')) {
        return Err(ParseError::Unsupported(c.pos));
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

fn scaled(magnitude: u64, exponent: usize, negative: bool, pos: usize) -> Result<Data, ParseError> {
    if exponent > 308 {
        return Err(ParseError::Syntax(14, pos));
    }
    // Independently compute a single rounded power, as in the table at 0x945558.
    let power: f64 = format!("1e{exponent}").parse().unwrap();
    let value = magnitude as f64 * power;
    if value.is_infinite() {
        return Err(ParseError::Syntax(14, pos));
    }
    Ok(Data::Float(if negative { -value } else { value }))
}
