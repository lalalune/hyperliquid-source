//! Array item and delimiter at #115 VAs 0x1705750 and 0x1705620.

/// State at entry to the next helper. Numeric parsing starts after any minus.
#[derive(Debug, PartialEq)]
pub enum Step {
    End,
    Syntax(u8),
    Number { positive: bool },
    InvalidType,
}

/// Advance over JSON whitespace and the sequence separator. Leave the closing
/// bracket to the caller. The first flag flips even on a bad first token.
pub fn start(rest: &mut &[u8], first: &mut bool) -> Step {
    fn skip(rest: &mut &[u8]) {
        while matches!(rest.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            *rest = &rest[1..];
        }
    }
    skip(rest);
    match rest.first() {
        None => return Step::Syntax(2),
        Some(b']') => return Step::End,
        _ if *first => *first = false,
        Some(b',') => {
            *rest = &rest[1..];
            skip(rest);
            match rest.first() {
                None => return Step::Syntax(5),
                Some(b']') => return Step::Syntax(21),
                _ => {}
            }
        }
        _ => return Step::Syntax(7),
    }
    match rest[0] {
        b'-' => {
            *rest = &rest[1..];
            Step::Number { positive: false }
        }
        b'0'..=b'9' => Step::Number { positive: true },
        _ => Step::InvalidType,
    }
}

/// Classification before constructing an error or writing the caller slot.
#[derive(Debug, PartialEq)]
pub enum Item {
    End,
    Byte(u8),
    Error(u64),
    InvalidValue { tag: u8, payload: u64 },
}

/// Interpret the two words returned by 0x1700040. Only 3 bypasses formatting.
pub fn number(kind: u64, payload: u64) -> Item {
    if kind == 3 {
        return Item::Error(payload);
    }
    match kind as u32 {
        1 | 2 if payload < 256 => Item::Byte(payload as u8),
        1 | 2 => Item::InvalidValue {
            tag: kind as u8,
            payload,
        },
        _ => Item::InvalidValue { tag: 3, payload },
    }
}

impl Item {
    /// Supply a label for the formatted and position-adjusted error. An
    /// existing error pointer is forwarded unchanged. Preserve inactive bytes.
    pub fn write(self, slot: &mut [u8; 16], formatted: u64) {
        match self {
            Self::End => slot[..2].fill(0),
            Self::Byte(value) => slot[..3].copy_from_slice(&[0, 1, value]),
            e => {
                let address = match e {
                    Self::Error(ptr) => ptr,
                    _ => formatted,
                };
                slot[8..].copy_from_slice(&address.to_le_bytes());
                slot[0] = 1;
            }
        }
    }
}

/// Exit from the integer path of 0x1700040 and 0x16ffcf0.
/// The caller retains the sign for any continuation. A leading zero uses
/// a different error constructor from a missing or invalid initial digit.
#[derive(Debug, PartialEq)]
pub enum Integer {
    Complete(Item),
    CurrentError(u8),
    PeekError(u8),
    Overflow(u64),
    Decimal(u64),
    Exponent(u64),
}

/// Called after Step::Number. Leave any overflow digit, decimal point,
/// exponent marker or delimiter at the front of the remaining input.
pub fn integer(rest: &mut &[u8], positive: bool) -> Integer {
    use Integer::*;
    let Some((&digit, tail)) = rest.split_first() else {
        return CurrentError(5);
    };
    *rest = tail;
    if !digit.is_ascii_digit() {
        return CurrentError(13);
    }
    let mut magnitude = u64::from(digit - b'0');
    while let Some(&next @ b'0'..=b'9') = rest.first() {
        if magnitude == 0 {
            return PeekError(13);
        }
        let Some(value) = magnitude
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(next - b'0')))
        else {
            return Overflow(magnitude);
        };
        magnitude = value;
        *rest = &rest[1..];
    }
    match rest.first() {
        Some(b'.') => Decimal(magnitude),
        Some(b'e' | b'E') => Exponent(magnitude),
        _ if positive => Complete(number(1, magnitude)),
        _ if (1..=1u64 << 63).contains(&magnitude) => Complete(number(2, magnitude.wrapping_neg())),
        // The negative-zero and below-i64-min paths use a signed double.
        _ => Complete(number(0, (-(magnitude as f64)).to_bits())),
    }
}

pub mod decimal;
