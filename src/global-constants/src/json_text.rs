//! Dependency-free model of the `StaticConfig` JSON grammar at node #115 `0x1775dd0`.
//!
//! Builds without the `node-json` feature read the configuration through it, so crates that only
//! need the constants do not lock serde_json. With the feature, `read_conf` uses the same
//! serde_json instance as the node and this model is compared against it in `tests/json_paths.rs`.

use std::fmt;
use std::str::FromStr;

use crate::aws_name::{read_aws_name_fallback, AwsName};
use crate::static_config::file_repr;

/// Stand-in for `serde_json::from_str` in builds without the `node-json` feature.
pub fn from_str<T: From<file_repr::StaticConfig>>(text: &str) -> Result<T, StaticConfigParseError> {
    let aws_name = parse_static_config_json(text, read_aws_name_fallback)?;
    Ok(file_repr::StaticConfig { aws_name }.into())
}

/// JSON whitespace bitmask observed in `0x1773098`, `0x1775dd0`, and `0x1777080`:
/// bits 9 (`\t`), 10 (`\n`), 13 (`\r`), and 32 (`' '`).
/// Notably excludes `\x0b`, `\x0c`, and non-ASCII whitespace such as U+00A0.
pub const JSON_WHITESPACE_MASK: u64 = 0x1_0000_2600;

/// Error classes produced by the `StaticConfig` JSON parser (`0x1775dd0`/`0x17771b0`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StaticConfigParseError {
    Eof,
    ExpectedStructObjectOrSeq,
    ExpectedString,
    ExpectedColon,
    ExpectedCommaOrClose,
    DuplicateField,
    UnknownVariant,
    InvalidUnitVariant,
    InvalidJsonValue,
    TrailingCharacters,
}

impl fmt::Display for StaticConfigParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("unexpected end of JSON input"),
            Self::ExpectedStructObjectOrSeq => f.write_str("expected struct StaticConfig"),
            Self::ExpectedString => f.write_str("expected JSON string"),
            Self::ExpectedColon => f.write_str("expected `:`"),
            Self::ExpectedCommaOrClose => f.write_str("expected `,` or closing delimiter"),
            Self::DuplicateField => f.write_str("duplicate field `aws_name`"),
            Self::UnknownVariant => f.write_str("unknown AwsName variant"),
            Self::InvalidUnitVariant => f.write_str("invalid externally-tagged unit variant"),
            Self::InvalidJsonValue => f.write_str("invalid JSON value"),
            Self::TrailingCharacters => f.write_str("trailing characters after JSON document"),
        }
    }
}

impl std::error::Error for StaticConfigParseError {}

/// Test whether `b` is accepted by the node #115 whitespace mask `0x100002600`.
#[inline]
pub const fn is_json_whitespace(b: u8) -> bool {
    b <= 32 && ((JSON_WHITESPACE_MASK >> b) & 1) != 0
}

/// Parse a `StaticConfig` JSON document (`0x1775dd0` -> `0x17771b0` -> `0x1773070`).
///
/// Mirrors the serde_json deserializer observed in node #115:
/// - Accepts `{ ... }` (ignoring unknown fields, rejecting duplicate `"aws_name"`)
///   and `[ ... ]` (0-element or 1-element tuple form).
/// - Accepts `"aws_name"` values as either a JSON string `"NvTestnet"` or an
///   externally-tagged unit variant object `{"NvTestnet": null}`.
/// - Invokes `missing_name_fallback` when a well-formed object omits `"aws_name"`
///   or an array is empty `[]`, even if trailing data later invalidates the document.
/// - Enforces trailing-whitespace-only end check using [`JSON_WHITESPACE_MASK`].
pub fn parse_static_config_json(
    input: &str,
    missing_name_fallback: impl FnOnce() -> AwsName,
) -> Result<AwsName, StaticConfigParseError> {
    let mut parser = JsonParser::new(input.as_bytes());
    parser.skip_ws();
    let Some(first) = parser.peek() else {
        return Err(StaticConfigParseError::Eof);
    };

    let parsed = match first {
        b'{' => parser.parse_object()?,
        b'[' => parser.parse_seq()?,
        _ => return Err(StaticConfigParseError::ExpectedStructObjectOrSeq),
    };

    // The map and sequence defaults at 0x1777a3b and 0x1777a21 run inside
    // deserialize_struct, before from_trait scans for trailing input at 0x1775e50.
    let name = parsed.unwrap_or_else(missing_name_fallback);
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(StaticConfigParseError::TrailingCharacters);
    }
    Ok(name)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if is_json_whitespace(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_object(&mut self) -> Result<Option<AwsName>, StaticConfigParseError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut found: Option<AwsName> = None;

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(None);
        }

        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(StaticConfigParseError::ExpectedColon);
            }
            self.skip_ws();
            if key == "aws_name" {
                if found.is_some() {
                    return Err(StaticConfigParseError::DuplicateField);
                }
                found = Some(self.parse_aws_name_value()?);
            } else {
                self.skip_value()?;
            }
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(StaticConfigParseError::ExpectedCommaOrClose),
            }
        }

        Ok(found)
    }

    fn parse_seq(&mut self) -> Result<Option<AwsName>, StaticConfigParseError> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(None);
        }
        let name = self.parse_aws_name_value()?;
        self.skip_ws();
        if self.bump() != Some(b']') {
            return Err(StaticConfigParseError::ExpectedCommaOrClose);
        }
        Ok(Some(name))
    }

    /// Matches `0x1773070` (`AwsName` serde deserializer): accepts `"Variant"`
    /// or `{"Variant": null}`.
    fn parse_aws_name_value(&mut self) -> Result<AwsName, StaticConfigParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let s = self.parse_string()?;
                AwsName::from_str(&s).map_err(|_| StaticConfigParseError::UnknownVariant)
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                let s = self.parse_string()?;
                let variant =
                    AwsName::from_str(&s).map_err(|_| StaticConfigParseError::UnknownVariant)?;
                self.skip_ws();
                if self.bump() != Some(b':') {
                    return Err(StaticConfigParseError::ExpectedColon);
                }
                self.skip_ws();
                if !self.consume_literal(b"null") {
                    return Err(StaticConfigParseError::InvalidUnitVariant);
                }
                self.skip_ws();
                if self.bump() != Some(b'}') {
                    return Err(StaticConfigParseError::InvalidUnitVariant);
                }
                Ok(variant)
            }
            None => Err(StaticConfigParseError::Eof),
            Some(_) => Err(StaticConfigParseError::ExpectedString),
        }
    }

    fn parse_string(&mut self) -> Result<String, StaticConfigParseError> {
        if self.bump() != Some(b'"') {
            return Err(StaticConfigParseError::ExpectedString);
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bump().ok_or(StaticConfigParseError::Eof)?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(StaticConfigParseError::InvalidJsonValue);
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(StaticConfigParseError::InvalidJsonValue);
                                }
                                let scalar = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar)
                                    .ok_or(StaticConfigParseError::InvalidJsonValue)?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or(StaticConfigParseError::InvalidJsonValue)?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(StaticConfigParseError::InvalidJsonValue),
                    }
                }
                0x00..=0x1F => return Err(StaticConfigParseError::InvalidJsonValue),
                _ if b.is_ascii() => out.push(b as char),
                _ => {
                    // Decode the full UTF-8 char starting at `self.pos - 1`,
                    // validating only that char's bytes. Validating the whole
                    // remaining suffix here (as this used to) re-scans the rest
                    // of the document for every character, so a long key or a
                    // document with many fields parses in quadratic time;
                    // serde_json and `skip_string` below are both linear.
                    let start = self.pos - 1;
                    let width = match b {
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    let end = (start + width).min(self.bytes.len());
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| StaticConfigParseError::InvalidJsonValue)?;
                    let ch = text
                        .chars()
                        .next()
                        .ok_or(StaticConfigParseError::InvalidJsonValue)?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(StaticConfigParseError::Eof)
    }

    fn parse_hex4(&mut self) -> Result<u16, StaticConfigParseError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(StaticConfigParseError::Eof);
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| StaticConfigParseError::InvalidJsonValue)?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StaticConfigParseError::InvalidJsonValue);
        }
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| StaticConfigParseError::InvalidJsonValue)
    }

    fn consume_literal(&mut self, lit: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    // At 0x1777649 and 0x177783b ignored values and nested keys use
    // 0x5c56dd0. It validates each escape without decoding surrogate pairs.
    fn skip_string(&mut self) -> Result<(), StaticConfigParseError> {
        if self.bump() != Some(b'"') {
            return Err(StaticConfigParseError::ExpectedString);
        }
        while let Some(byte) = self.bump() {
            match byte {
                b'"' => return Ok(()),
                b'\\' => match self.bump().ok_or(StaticConfigParseError::Eof)? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        self.parse_hex4()?;
                    }
                    _ => return Err(StaticConfigParseError::InvalidJsonValue),
                },
                0..=0x1f => return Err(StaticConfigParseError::InvalidJsonValue),
                _ => {}
            }
        }
        Err(StaticConfigParseError::Eof)
    }

    fn skip_value(&mut self) -> Result<(), StaticConfigParseError> {
        // Unknown fields are skipped with an explicit container stack, not
        // recursion: a deeply nested value (`{"x":[[[...]]]}`) used to recurse
        // until the stack overflowed. serde_json skips an unknown struct field
        // iteratively and without a depth limit, so it accepts such a document;
        // this model does the same (tests/json_paths.rs checks it at depth 300).
        let mut open: Vec<u8> = Vec::new();
        'value: loop {
            self.skip_ws();
            let Some(b) = self.peek() else {
                return Err(StaticConfigParseError::Eof);
            };
            match b {
                b'"' => self.skip_string()?,
                b'{' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                    } else {
                        self.skip_ws();
                        self.skip_string()?;
                        self.skip_ws();
                        if self.bump() != Some(b':') {
                            return Err(StaticConfigParseError::ExpectedColon);
                        }
                        open.push(b'{');
                        continue 'value;
                    }
                }
                b'[' => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                    } else {
                        open.push(b'[');
                        continue 'value;
                    }
                }
                b't' => {
                    if !self.consume_literal(b"true") {
                        return Err(StaticConfigParseError::InvalidJsonValue);
                    }
                }
                b'f' => {
                    if !self.consume_literal(b"false") {
                        return Err(StaticConfigParseError::InvalidJsonValue);
                    }
                }
                b'n' => {
                    if !self.consume_literal(b"null") {
                        return Err(StaticConfigParseError::InvalidJsonValue);
                    }
                }
                b'-' | b'0'..=b'9' => self.skip_number()?,
                _ => return Err(StaticConfigParseError::InvalidJsonValue),
            }
            // One value is complete; close every container it completes.
            while let Some(&kind) = open.last() {
                self.skip_ws();
                match (kind, self.bump()) {
                    (b'{', Some(b',')) => {
                        self.skip_ws();
                        self.skip_string()?;
                        self.skip_ws();
                        if self.bump() != Some(b':') {
                            return Err(StaticConfigParseError::ExpectedColon);
                        }
                        continue 'value;
                    }
                    (b'[', Some(b',')) => continue 'value,
                    (b'{', Some(b'}')) | (b'[', Some(b']')) => {
                        open.pop();
                    }
                    _ => return Err(StaticConfigParseError::ExpectedCommaOrClose),
                }
            }
            return Ok(());
        }
    }

    fn skip_number(&mut self) -> Result<(), StaticConfigParseError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.bump() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(StaticConfigParseError::InvalidJsonValue),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StaticConfigParseError::InvalidJsonValue);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StaticConfigParseError::InvalidJsonValue);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeply_nested_unknown_field_is_skipped_without_a_stack_overflow() {
        // serde_json skips an unknown field without a depth limit, so the
        // model accepts it too; it must not recurse once per level.
        for depth in [10, 500, 100_000] {
            let deep = format!(
                "{{\"aws_name\":\"Ec\",\"x\":{}1{}}}",
                "[".repeat(depth),
                "]".repeat(depth)
            );
            assert_eq!(
                parse_static_config_json(&deep, || AwsName::Ec),
                Ok(AwsName::Ec)
            );
        }
        let unclosed = format!("{{\"aws_name\":\"Ec\",\"x\":{}1}}", "[".repeat(500));
        assert!(parse_static_config_json(&unclosed, || AwsName::Ec).is_err());
    }

    #[test]
    fn long_and_multibyte_strings_parse_char_by_char() {
        // `parse_string` used to validate the whole remaining suffix for
        // every character, making long keys (and many-field documents)
        // quadratic. It now examines each character once; results must be
        // unchanged for long ASCII, multibyte, and mixed strings.
        let long_key = "k".repeat(100_000);
        let doc = format!("{{\"{long_key}\":1,\"aws_name\":\"Ec\"}}");
        assert_eq!(parse_static_config_json(&doc, || AwsName::Ea), Ok(AwsName::Ec));

        let mut many = String::from("{");
        for i in 0..5_000 {
            many.push_str(&format!("\"k{i}\":1,"));
        }
        many.push_str("\"aws_name\":\"Ec\"}");
        assert_eq!(parse_static_config_json(&many, || AwsName::Ea), Ok(AwsName::Ec));

        // Multibyte keys are unknown fields; a multibyte aws_name value is
        // still an unknown variant, and escaped keys still decode.
        let doc = "{\"caf\\u00e9\":1,\"\\u0061ws_name\":\"Ec\"}";
        assert_eq!(parse_static_config_json(doc, || AwsName::Ea), Ok(AwsName::Ec));
        let doc = "{\"aws_name\":\"caf\u{e9}\u{1f600}\"}";
        assert_eq!(
            parse_static_config_json(doc, || AwsName::Ea),
            Err(StaticConfigParseError::UnknownVariant)
        );
        let doc = "{\"caf\u{e9}\u{1f600}\":1,\"aws_name\":\"Ec\"}";
        assert_eq!(parse_static_config_json(doc, || AwsName::Ea), Ok(AwsName::Ec));
    }
}
