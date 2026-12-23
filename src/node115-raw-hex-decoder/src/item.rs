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
