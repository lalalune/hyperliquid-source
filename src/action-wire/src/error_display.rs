//! Action error Display template byte decoder and verified tag constants (`0x46ef710`).
//!
//! Anchored to `research/work-items/action-wire-error-display-115`
//! (418 tags `0..=417`, 337 static strings + 81 templates, 12,540 cases, 0 mismatches).

/// Total number of error tag arms in node #115's Display table `0x7d8c1c`.
pub const ERROR_TAG_COUNT: usize = 418;

/// Success discriminant immediately past the 418-entry error table (`0x1a2` = 418).
pub const ACTION_SUCCESS_TAG: u16 = 0x1a2;

/// Core wire, replay, signature, and expiry error tags verified in `0x46ef710`.
pub const TAG_VAULT_FORBIDDEN: u16 = 21;
pub const TAG_NONCE_ALREADY_USED: u16 = 93;
pub const TAG_NONCE_MISMATCH: u16 = 96;
pub const TAG_TOO_MANY_PENDING_NONCES: u16 = 97;
pub const TAG_RECOVERY_FAILED: u16 = 126;
pub const TAG_EXPIRY_UNSUPPORTED: u16 = 144;
pub const TAG_MAINNET_TESTNET_SIGNATURE: u16 = 147;
pub const TAG_MANUAL_UNJAIL_COOLDOWN: u16 = 159;
pub const TAG_NONCE_TOO_LOW: u16 = 203;
pub const TAG_NONCE_TOO_HIGH: u16 = 204;
pub const TAG_NONCE_DUPLICATE: u16 = 205;
pub const TAG_ACTION_ALREADY_EXPIRED: u16 = 208;

/// Decoded piece of a node #115 Rust `core::fmt::Arguments` template byte string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplatePiece<'a> {
    Literal(&'a [u8]),
    Argument,
}

/// Errors returned when decoding a malformed template byte slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateDecodeError {
    MissingTerminator,
    ArgumentCount { expected: usize, actual: usize },
    TruncatedLongLength,
    TruncatedLiteral { expected: usize, available: usize },
    UnexpectedOpcode(u8),
}

/// Decodes a node #115 Display template byte stream (`0x1680500` grammar):
/// - `0x00`: terminator
/// - `0x01..=0x7f`: short literal of that byte length
/// - `0x80`: long literal followed by little-endian `u16` length (used by tag 82)
/// - `0xc0`: next argument slot (`{}`)
pub fn decode_template(bytes: &[u8]) -> Result<Vec<TemplatePiece<'_>>, TemplateDecodeError> {
    let mut pieces = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let op = bytes[i];
        i += 1;
        match op {
            0x00 => return Ok(pieces),
            0x01..=0x7f => {
                let len = usize::from(op);
                if i + len > bytes.len() {
                    return Err(TemplateDecodeError::TruncatedLiteral {
                        expected: len,
                        available: bytes.len() - i,
                    });
                }
                pieces.push(TemplatePiece::Literal(&bytes[i..i + len]));
                i += len;
            }
            0x80 => {
                if i + 2 > bytes.len() {
                    return Err(TemplateDecodeError::TruncatedLongLength);
                }
                let len = usize::from(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
                i += 2;
                if i + len > bytes.len() {
                    return Err(TemplateDecodeError::TruncatedLiteral {
                        expected: len,
                        available: bytes.len() - i,
                    });
                }
                pieces.push(TemplatePiece::Literal(&bytes[i..i + len]));
                i += len;
            }
            0xc0 => pieces.push(TemplatePiece::Argument),
            other => return Err(TemplateDecodeError::UnexpectedOpcode(other)),
        }
    }
    Err(TemplateDecodeError::MissingTerminator)
}

/// Renders a decoded template by substituting formatted `args` for `{}` placeholders.
pub fn render_template(bytes: &[u8], args: &[&str]) -> Result<String, TemplateDecodeError> {
    let pieces = decode_template(bytes)?;
    let mut out = String::new();
    let expected = pieces
        .iter()
        .filter(|p| matches!(p, TemplatePiece::Argument))
        .count();
    if args.len() != expected {
        return Err(TemplateDecodeError::ArgumentCount {
            expected,
            actual: args.len(),
        });
    }
    let mut arg_idx = 0usize;
    for piece in pieces {
        match piece {
            TemplatePiece::Literal(lit) => out.push_str(&String::from_utf8_lossy(lit)),
            TemplatePiece::Argument => {
                out.push_str(args[arg_idx]);
                arg_idx += 1;
            }
        }
    }
    Ok(out)
}

mod messages;
mod nested;
mod record;
pub use record::{render_record_with, render_record_with_display, revert_message};

/// Exact static or template text with one {} for each formatter invocation.
pub const fn known_wire_error_text(tag: u16) -> Option<&'static str> {
    if (tag as usize) < ERROR_TAG_COUNT {
        Some(messages::MESSAGES[tag as usize])
    } else {
        None
    }
}

/// Sources in the #115 argument array. Payload offsets include the tag word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgumentSource {
    PayloadRef(usize),
    PayloadWord(usize),
    Immediate(u64),
    StaticWord(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argument {
    pub formatter_va: u64,
    pub source: ArgumentSource,
}

impl Argument {
    /// Default Display paths for the scalar slots. Never follow a pointer
    /// found in a caller's byte buffer.
    pub fn scalar(self, record: &[u8]) -> Option<String> {
        use ArgumentSource::*;
        let word = match self.source {
            PayloadRef(offset) if self.formatter_va == 0x46dd780 => {
                return Some(
                    if *record.get(offset)? == 0 {
                        "immediately after network upgrade"
                    } else {
                        "during extreme L1 congestion"
                    }
                    .to_owned(),
                );
            }
            PayloadRef(offset) if self.formatter_va == 0x46dd5e0 => {
                return Some(
                    u32::from_le_bytes(record.get(offset..)?.get(..4)?.try_into().ok()?)
                        .to_string(),
                );
            }
            PayloadRef(offset) | PayloadWord(offset) => {
                u64::from_le_bytes(record.get(offset..)?.get(..8)?.try_into().ok()?)
            }
            Immediate(n) | StaticWord(n) => n,
        };
        match self.formatter_va {
            0x1689420 | 0x44dbf30 => Some(word.to_string()),
            0x1688740 | 0x44dbe80 | 0x44e5c20 | 0x46dd7b0 => Some(f64::from_bits(word).to_string()),
            _ => None,
        }
    }
}

pub const fn arguments(tag: u16) -> Option<&'static [Argument]> {
    if (tag as usize) < ERROR_TAG_COUNT {
        Some(messages::arguments(tag))
    } else {
        None
    }
}

/// Substitute formatted arguments in the order established by 0x46ef710.
/// Return None for an invalid tag or an unresolved formatter.
pub fn render_error(
    tag: u16,
    mut format: impl FnMut(Argument) -> Option<String>,
) -> Option<String> {
    let mut pieces = known_wire_error_text(tag)?.split("{}");
    let mut message = pieces.next()?.to_owned();
    for &arg in arguments(tag)? {
        message.push_str(&format(arg)?);
        message.push_str(pieces.next()?);
    }
    Some(message)
}

/// Render a record whose data is all inline. Use [render_record_with]
/// to supply bytes from separately captured strings or vectors.
pub fn render_record(record: &[u8]) -> Option<String> {
    render_record_with(record, |_, _| None)
}
