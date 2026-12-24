#![no_std]

//! The bounded node #115 HIP-3 `disabled_state` enum name codec.
//!
//! This models the four observed enum tags, exact variant names, and the JSON
//! unit-variant representation. It does not encode the enclosing MessagePack
//! state record or reproduce the native serde error ABI.

/// HIP-3 DEX disabled-state enum, in the observed declaration/tag order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DisabledState {
    Na = 0,
    UserDisabled = 1,
    ValidatorDisabled = 2,
    M = 3,
}

impl DisabledState {
    /// Return the exact variant spelling observed in node #115.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Na => "Na",
            Self::UserDisabled => "UserDisabled",
            Self::ValidatorDisabled => "ValidatorDisabled",
            Self::M => "m",
        }
    }

    /// Decode one of the four exact UTF-8 names. Matching is case-sensitive.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::from_bytes(name.as_bytes())
    }

    /// Visit a decoded JSON identifier. The boxed diagnostic precedes any
    /// location information added by the enclosing JSON parser.
    #[inline(never)]
    pub fn visit_str(input: &str) -> Result<Self, alloc::boxed::Box<UnknownVariant>> {
        const NAMES: &[&str] = &[
            DisabledState::Na.name(),
            DisabledState::UserDisabled.name(),
            DisabledState::ValidatorDisabled.name(),
            DisabledState::M.name(),
        ];
        match input {
            "Na" => Ok(Self::Na),
            "UserDisabled" => Ok(Self::UserDisabled),
            "ValidatorDisabled" => Ok(Self::ValidatorDisabled),
            "m" => Ok(Self::M),
            _ => Err(UnknownVariant::expected_one_of(input, NAMES)),
        }
    }

    fn from_bytes(name: &[u8]) -> Option<Self> {
        match name {
            b"Na" => Some(Self::Na),
            b"UserDisabled" => Some(Self::UserDisabled),
            b"ValidatorDisabled" => Some(Self::ValidatorDisabled),
            b"m" => Some(Self::M),
            _ => None,
        }
    }

    /// Visit a binary variant identifier. Only the diagnostic uses lossy UTF-8.
    /// The error is the MessagePack syntax message without its native wrapper.
    pub fn visit_bytes(input: &[u8]) -> Result<Self, alloc::string::String> {
        if let Some(state) = Self::from_bytes(input) {
            return Ok(state);
        }
        let shown = alloc::string::String::from_utf8_lossy(input);
        Err(alloc::format!(
            "unknown variant `{shown}`, expected one of `{}`, `{}`, `{}`, `{}`",
            Self::Na.name(),
            Self::UserDisabled.name(),
            Self::ValidatorDisabled.name(),
            Self::M.name(),
        ))
    }

    /// Decode the one-byte enum tag used by the observed writer jump table.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Na),
            1 => Some(Self::UserDisabled),
            2 => Some(Self::ValidatorDisabled),
            3 => Some(Self::M),
            _ => None,
        }
    }

    /// Tagged visitor result word observed for the recognized variants.
    /// The low byte is the success marker `0x09`; the tag occupies bits 8..15.
    pub const fn tagged_result_word(self) -> u64 {
        0x09 | ((self as u64) << 8)
    }

    /// Append the JSON unit-variant text, including its surrounding quotes.
    ///
    /// Variant names contain only ASCII letters, so the observed output needs
    /// no JSON escaping. This appends bytes only; it does not model capacity
    /// growth or the native writer's error result.
    pub fn append_json(self, output: &mut alloc::vec::Vec<u8>) {
        output.push(b'"');
        output.extend_from_slice(self.name().as_bytes());
        output.push(b'"');
    }
}

extern crate alloc;

/// An unknown JSON enum identifier, before parser position adjustment.
#[derive(Debug, PartialEq, Eq)]
pub struct UnknownVariant(pub alloc::string::String);

impl UnknownVariant {
    #[cold]
    #[inline(never)]
    /// Format the multi-choice diagnostic used by the four-name visitor.
    pub fn expected_one_of(input: &str, names: &[&str]) -> alloc::boxed::Box<Self> {
        alloc::boxed::Box::new(Self(alloc::format!(
            "unknown variant `{input}`, expected one of `{}`",
            names.join("`, `"),
        )))
    }
}

/// Failures while reading the key of a disabled-state JSON enum object.
/// The string decoder and the enclosing parser retain their own error types.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError<E> {
    Eof,
    ClosingBrace,
    ExpectedQuote,
    ExpectedColon,
    String(E),
    Unknown(alloc::boxed::Box<UnknownVariant>),
}

impl DisabledState {
    /// Read the key after the opening brace, through the colon only.
    /// The decoder starts just after the opening quote. It consumes the
    /// closing quote and returns decoded text, possibly from scratch storage.
    /// On failure the cursor retains all progress made by the decoder.
    pub fn read_json_key<'a, S: AsRef<str>, E>(
        rest: &mut &'a [u8],
        decode: impl FnOnce(&mut &'a [u8]) -> Result<S, E>,
    ) -> Result<Self, KeyError<E>> {
        Self::read_identifier(rest, decode, true)
    }

    fn read_identifier<'a, S: AsRef<str>, E>(
        rest: &mut &'a [u8],
        decode: impl FnOnce(&mut &'a [u8]) -> Result<S, E>,
        object: bool,
    ) -> Result<Self, KeyError<E>> {
        skip_space(rest);
        match rest.first() {
            None => return Err(KeyError::Eof),
            Some(b'}') => return Err(KeyError::ClosingBrace),
            Some(b'"') => *rest = &rest[1..],
            _ => return Err(KeyError::ExpectedQuote),
        }
        let text = decode(rest).map_err(KeyError::String)?;
        let state = Self::visit_str(text.as_ref()).map_err(KeyError::Unknown)?;
        if !object {
            return Ok(state);
        }
        skip_space(rest);
        match rest.first() {
            None => Err(KeyError::Eof),
            Some(b':') => {
                *rest = &rest[1..];
                Ok(state)
            }
            _ => Err(KeyError::ExpectedColon),
        }
    }
}

/// JSON positions use a one-based line and a byte offset since the last LF.
/// A decoder may supply line zero to request position repair.
#[derive(Debug, PartialEq, Eq)]
pub struct Located<E> {
    pub error: KeyError<E>,
    pub line: usize,
    pub column: usize,
}

impl<E> Located<E> {
    fn at(error: KeyError<E>, prefix: &[u8]) -> alloc::boxed::Box<Self> {
        let mut line = 1;
        let mut column = 0;
        for &byte in prefix {
            if byte == b'\n' {
                line += 1;
                column = 0;
            } else {
                column += 1;
            }
        }
        alloc::boxed::Box::new(Self {
            error,
            line,
            column,
        })
    }

    fn repair(self: alloc::boxed::Box<Self>, prefix: &[u8]) -> alloc::boxed::Box<Self> {
        if self.line != 0 {
            return self;
        }
        Self::at(self.error, prefix)
    }
}

impl DisabledState {
    /// Read a key using an absolute byte cursor in the original document.
    /// Start just after the opening brace. The decoder must leave a suffix
    /// of its input and can return an already positioned string error.
    pub fn read_json_key_at<'a, S: AsRef<str>, E>(
        input: &'a [u8],
        cursor: &mut usize,
        decode: impl FnOnce(&mut &'a [u8]) -> Result<S, alloc::boxed::Box<Located<E>>>,
    ) -> Result<Self, alloc::boxed::Box<Located<E>>> {
        Self::read_identifier_at(input, cursor, decode, true)
    }

    fn read_identifier_at<'a, S: AsRef<str>, E>(
        input: &'a [u8],
        cursor: &mut usize,
        decode: impl FnOnce(&mut &'a [u8]) -> Result<S, alloc::boxed::Box<Located<E>>>,
        object: bool,
    ) -> Result<Self, alloc::boxed::Box<Located<E>>> {
        let mut rest = &input[*cursor..];
        let result = Self::read_identifier(&mut rest, decode, object);
        *cursor = input.len() - rest.len();
        let consumed = &input[..*cursor];
        result.map_err(|error| {
            let syntax = match error {
                KeyError::String(e) => return e.repair(consumed),
                KeyError::Unknown(e) => return Located::at(KeyError::Unknown(e), consumed),
                KeyError::Eof => KeyError::Eof,
                KeyError::ClosingBrace => KeyError::ClosingBrace,
                KeyError::ExpectedQuote => KeyError::ExpectedQuote,
                KeyError::ExpectedColon => KeyError::ExpectedColon,
            };
            Located::at(syntax, &input[..(*cursor + 1).min(input.len())])
        })
    }
}

/// Failures in the string portion of a disabled-state JSON key.
#[derive(Debug, PartialEq, Eq)]
pub enum StringError<E> {
    Eof,
    Control,
    InvalidEscape,
    Unicode(E),
}

impl DisabledState {
    /// Read a key in a UTF-8 document. The Unicode callback receives the
    /// suffix after each backslash-u and must leave the unconsumed suffix.
    /// The byte cursor must begin just after the opening brace.
    pub fn read_json_key_str<'a, E>(
        input: &'a str,
        cursor: &mut usize,
        mut unicode: impl FnMut(&mut &'a str) -> Result<char, E>,
    ) -> Result<Self, alloc::boxed::Box<Located<StringError<E>>>> {
        Self::read_key_bytes(input, cursor, true, |rest| {
            let mut after = &input[input.len() - rest.len()..];
            let result = unicode(&mut after);
            *rest = after.as_bytes();
            result.map_err(StringError::Unicode)
        })
    }

    /// Decode a UTF-8 object key including strict JSON Unicode escapes.
    /// Start after the opening brace. On failure the byte cursor may
    /// point inside a UTF-8 character.
    pub fn read_json_key_utf8(
        input: &str,
        cursor: &mut usize,
    ) -> Result<Self, alloc::boxed::Box<Located<StringError<SurrogateError>>>> {
        Self::read_key_bytes(input, cursor, true, read_scalar)
    }

    fn read_key_bytes<'a, E>(
        input: &'a str,
        cursor: &mut usize,
        object: bool,
        mut unicode: impl FnMut(&mut &'a [u8]) -> Result<char, StringError<E>>,
    ) -> Result<Self, alloc::boxed::Box<Located<StringError<E>>>> {
        Self::read_identifier_at(
            input.as_bytes(),
            cursor,
            |rest| decode_string(input, rest, &mut unicode),
            object,
        )
    }
}

type DecodedString<'a, E> =
    Result<alloc::borrow::Cow<'a, str>, alloc::boxed::Box<Located<StringError<E>>>>;

fn decode_string<'a, E>(
    input: &'a str,
    rest: &mut &'a [u8],
    mut unicode: impl FnMut(&mut &'a [u8]) -> Result<char, StringError<E>>,
) -> DecodedString<'a, E> {
    use alloc::{borrow::Cow, string::String};
    let mut scratch = String::new();
    let failure = |kind, left: usize| {
        Located::at(
            KeyError::String(kind),
            &input.as_bytes()[..input.len() - left],
        )
    };
    loop {
        let text = &input[input.len() - rest.len()..];
        let Some(n) = rest
            .iter()
            .position(|&b| matches!(b, 0..=31 | b'"' | b'\\'))
        else {
            *rest = &[];
            return Err(failure(StringError::Eof, rest.len()));
        };
        let chunk = &text[..n];
        let stop = rest[n];
        *rest = &rest[n + 1..];
        match stop {
            b'"' if scratch.is_empty() => return Ok(Cow::Borrowed(chunk)),
            b'"' => {
                scratch.push_str(chunk);
                return Ok(Cow::Owned(scratch));
            }
            b'\\' => scratch.push_str(chunk),
            _ => return Err(failure(StringError::Control, rest.len())),
        }
        let Some((&escape, tail)) = rest.split_first() else {
            return Err(failure(StringError::Eof, rest.len()));
        };
        *rest = tail;
        scratch.push(match escape {
            b'"' | b'/' | b'\\' => escape as char,
            b'b' => '\x08',
            b'f' => '\x0c',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => unicode(rest).map_err(|e| failure(e, rest.len()))?,
            _ => return Err(failure(StringError::InvalidEscape, rest.len())),
        });
    }
}

/// Continue from UnitDiagnostic::StringStart, immediately after the quote.
/// A valid string is still an unexpected unit payload. Return its text for
/// the diagnostic, borrowing unescaped spans and owning decoded scratch.
/// Malformed input returns a positioned string failure in the original document.
pub fn read_json_unit_string<'a>(
    input: &'a str,
    cursor: &mut usize,
) -> DecodedString<'a, SurrogateError> {
    let mut rest = &input.as_bytes()[*cursor..];
    let result = decode_string(input, &mut rest, read_scalar);
    *cursor = input.len() - rest.len();
    result
}

/// Failure reading a four-byte JSON Unicode escape payload.
#[derive(Debug, PartialEq, Eq)]
pub enum HexError {
    Eof,
    InvalidEscape,
}

/// Consume one UTF-16 code unit after a JSON backslash-u, before pairing.
/// The reader consumes up to four bytes even if the first digit is invalid.
pub fn read_json_hex_unit(rest: &mut &[u8]) -> Result<u16, HexError> {
    let Some((digits, tail)) = rest.split_at_checked(4) else {
        *rest = &[];
        return Err(HexError::Eof);
    };
    *rest = tail;
    digits.iter().try_fold(0u16, |value, &digit| {
        let nibble = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return Err(HexError::InvalidEscape),
        };
        Ok((value << 4) | u16::from(nibble))
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum SurrogateError {
    UnpairedLowOrInvalidPair,
    MissingSecondEscape,
}

fn read_scalar(rest: &mut &[u8]) -> Result<char, StringError<SurrogateError>> {
    use StringError::{Eof, InvalidEscape, Unicode};
    use SurrogateError::{MissingSecondEscape, UnpairedLowOrInvalidPair};

    let unit = |bytes: &mut &[u8]| {
        read_json_hex_unit(bytes).map_err(|error| match error {
            HexError::Eof => Eof,
            HexError::InvalidEscape => InvalidEscape,
        })
    };
    let first = unit(rest)?;
    if !(0xd800..=0xdbff).contains(&first) {
        return char::from_u32(first.into()).ok_or(Unicode(UnpairedLowOrInvalidPair));
    }
    for expected in br"\u" {
        let (byte, tail) = rest.split_first().ok_or(Eof)?;
        *rest = tail;
        if byte != expected {
            return Err(Unicode(MissingSecondEscape));
        }
    }
    let second = unit(rest)?;
    char::decode_utf16([first, second])
        .next()
        .unwrap()
        .map_err(|_| Unicode(UnpairedLowOrInvalidPair))
}

/// Outcome of reading a disabled-state object payload after its colon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitError {
    Eof,
    InvalidLiteral,
    /// Hand off to the JSON type diagnostic at the first non-space byte.
    OtherType,
}

/// Consume the unit literal only. A mismatching byte after the initial n
/// belongs to the failed literal. A different initial byte remains unread.
pub fn read_json_unit(rest: &mut &[u8]) -> Result<(), UnitError> {
    skip_space(rest);
    match rest.first() {
        None => return Err(UnitError::Eof),
        Some(b'n') => *rest = &rest[1..],
        _ => return Err(UnitError::OtherType),
    }
    for expected in b"ull" {
        let (actual, tail) = rest.split_first().ok_or(UnitError::Eof)?;
        *rest = tail;
        if actual != expected {
            return Err(UnitError::InvalidLiteral);
        }
    }
    Ok(())
}

fn skip_space(rest: &mut &[u8]) {
    while matches!(rest.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *rest = &rest[1..];
    }
}

/// Errors at the JSON enum boundary. OtherType stops before invoking
/// the general JSON type diagnostic.
#[derive(Debug, PartialEq, Eq)]
pub enum JsonError {
    EofValue,
    ExpectedVariant,
    DepthLimit,
    Identifier(alloc::boxed::Box<Located<StringError<SurrogateError>>>),
    Unit(UnitError),
    EofObject,
    ExpectedEnd,
}

impl DisabledState {
    /// Decode one string or single-entry object at an absolute byte cursor.
    /// None disables depth checking. A checked budget must start positive.
    /// A limit error leaves zero and the opening brace unread. After any
    /// error stop parsing, since the cursor can lie inside a UTF-8 sequence.
    pub fn read_json(
        input: &str,
        cursor: &mut usize,
        depth: &mut Option<u8>,
    ) -> Result<Self, JsonError> {
        let mut rest = &input.as_bytes()[*cursor..];
        skip_space(&mut rest);
        *cursor = input.len() - rest.len();
        match rest.first() {
            None => return Err(JsonError::EofValue),
            Some(b'"') => {
                return Self::read_key_bytes(input, cursor, false, read_scalar)
                    .map_err(JsonError::Identifier)
            }
            Some(b'{') => {}
            _ => return Err(JsonError::ExpectedVariant),
        }
        if let Some(left) = depth {
            *left = left.checked_sub(1).expect("exhausted JSON depth on entry");
            if *left == 0 {
                return Err(JsonError::DepthLimit);
            }
        }
        *cursor += 1;
        let result = Self::read_json_key_utf8(input, cursor)
            .map_err(JsonError::Identifier)
            .and_then(|state| {
                let mut value = &input.as_bytes()[*cursor..];
                let unit = read_json_unit(&mut value);
                *cursor = input.len() - value.len();
                unit.map_err(JsonError::Unit)?;
                Ok(state)
            });
        if let Some(left) = depth {
            *left += 1;
        }
        let state = result?;
        let mut tail = &input.as_bytes()[*cursor..];
        skip_space(&mut tail);
        *cursor = input.len() - tail.len();
        match tail.first() {
            Some(b'}') => {
                *cursor += 1;
                Ok(state)
            }
            None => Err(JsonError::EofObject),
            _ => Err(JsonError::ExpectedEnd),
        }
    }
}

/// Result of continuing past the unit reader's OtherType handoff.
/// Container delimiters stay unread. Numbers stop at the magnitude parser.
#[derive(Debug, PartialEq, Eq)]
pub enum UnitDiagnostic {
    Boolean(bool),
    Sequence,
    Map,
    ExpectedValue,
    NumberStart { negative: bool },
    StringStart,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DiagnosticError {
    Reader(JsonError),
    Payload(UnitDiagnostic),
}

impl DisabledState {
    /// As read_json, continuing into the unexpected-value diagnostic.
    /// The depth budget is already restored on return, including on errors.
    pub fn read_json_diagnostic(
        input: &str,
        cursor: &mut usize,
        depth: &mut Option<u8>,
    ) -> Result<Self, DiagnosticError> {
        use UnitDiagnostic::*;
        match Self::read_json(input, cursor, depth) {
            Err(JsonError::Unit(UnitError::OtherType)) => {}
            result => return result.map_err(DiagnosticError::Reader),
        }
        let bytes = input.as_bytes();
        let diagnostic = match bytes[*cursor] {
            b'[' => Sequence,
            b'{' => Map,
            b'"' => {
                *cursor += 1;
                StringStart
            }
            b'-' => {
                *cursor += 1;
                NumberStart { negative: true }
            }
            b'0'..=b'9' => NumberStart { negative: false },
            first @ (b't' | b'f') => {
                let value = first == b't';
                *cursor += 1;
                let suffix: &[u8] = if value { b"rue" } else { b"alse" };
                for expected in suffix {
                    let Some(actual) = bytes.get(*cursor) else {
                        return Err(DiagnosticError::Reader(JsonError::Unit(UnitError::Eof)));
                    };
                    *cursor += 1;
                    if actual != expected {
                        return Err(DiagnosticError::Reader(JsonError::Unit(
                            UnitError::InvalidLiteral,
                        )));
                    }
                }
                Boolean(value)
            }
            _ => ExpectedValue,
        };
        Err(DiagnosticError::Payload(diagnostic))
    }
}

/// Continuation of NumberStart in an unexpected HIP-3 unit payload.
/// Even a well-formed magnitude is diagnostic data, never a valid unit.
#[derive(Debug, PartialEq, Eq)]
pub enum UnitMagnitude {
    Eof,
    InvalidFirstByte,
    LeadingZero,
    Short(u64),
    /// Prefix before the first digit requiring the long-number helper.
    Long(u64),
}

/// Start at the byte cursor returned by NumberStart (sign already handled).
/// A bad first byte is consumed even if it starts a multibyte character.
pub fn read_unit_magnitude(input: &str, cursor: &mut usize) -> UnitMagnitude {
    use UnitMagnitude::*;
    let bytes = input.as_bytes();
    let Some(&first) = bytes.get(*cursor) else {
        return Eof;
    };
    *cursor += 1;
    if first == b'0' {
        return if bytes.get(*cursor).is_some_and(u8::is_ascii_digit) {
            LeadingZero
        } else {
            Short(0)
        };
    }
    if !first.is_ascii_digit() {
        return InvalidFirstByte;
    }
    let mut value = u64::from(first - b'0');
    while let Some(&digit @ b'0'..=b'9') = bytes.get(*cursor) {
        let Some(next) = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(digit - b'0')))
        else {
            return Long(value);
        };
        value = next;
        *cursor += 1;
    }
    Short(value)
}
