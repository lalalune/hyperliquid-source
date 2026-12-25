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

fn json_position(prefix: &[u8]) -> (usize, usize) {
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
    (line, column)
}

impl<E> Located<E> {
    fn at(error: KeyError<E>, prefix: &[u8]) -> alloc::boxed::Box<Self> {
        let (line, column) = json_position(prefix);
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

/// JSON number diagnostic at a byte position in the original document.
#[derive(Debug, PartialEq, Eq)]
pub struct NumberError {
    /// JSON error code 5 for EOF, 13 for invalid syntax, or 14 for overflow.
    pub code: u8,
    pub line: usize,
    pub column: usize,
}

/// Initial magnitude failures are a subset of numeric errors.
pub type MagnitudeError = NumberError;

impl NumberError {
    fn at(input: &str, end: usize, code: u8) -> Self {
        let (line, column) = json_position(&input.as_bytes()[..end]);
        Self { code, line, column }
    }
}

/// As read_unit_magnitude, with the target's byte position on failure.
/// A second digit after zero is included in the position but stays unread.
pub fn read_positioned_magnitude(
    input: &str,
    cursor: &mut usize,
) -> Result<UnitMagnitude, MagnitudeError> {
    use UnitMagnitude::*;
    let (code, end) = match read_unit_magnitude(input, cursor) {
        Eof => (5, *cursor),
        InvalidFirstByte => (13, *cursor),
        LeadingZero => (13, *cursor + 1),
        n @ (Short(_) | Long(_)) => return Ok(n),
    };
    Err(NumberError::at(input, end, code))
}

/// Unexpected number in the JSON unit position. Float payloads retain
/// their binary64 bits, including the sign of zero.
#[derive(Debug, PartialEq, Eq)]
pub enum UnitNumber {
    Float(u64),
    Unsigned(u64),
    Signed(i64),
    Eof,
    Invalid,
    LeadingZero,
    LongInteger(u64),
    OutOfRange,
    Exponent { significand: u64, scale: i32 },
}

/// Continue from NumberStart. Long integer and exponent routes leave
/// the triggering byte unread. Fraction length must fit a signed i32.
pub fn read_unit_number(input: &str, cursor: &mut usize, negative: bool) -> UnitNumber {
    use UnitNumber::*;
    let value = match read_unit_magnitude(input, cursor) {
        UnitMagnitude::Short(n) => n,
        UnitMagnitude::Long(n) => return LongInteger(n),
        UnitMagnitude::Eof => return Eof,
        UnitMagnitude::InvalidFirstByte => return Invalid,
        UnitMagnitude::LeadingZero => return LeadingZero,
    };
    number_suffix(input.as_bytes(), cursor, negative, value, 0)
}

fn number_suffix(
    bytes: &[u8],
    cursor: &mut usize,
    negative: bool,
    mut value: u64,
    mut scale: i32,
) -> UnitNumber {
    use UnitNumber::*;
    let decimal = bytes.get(*cursor) == Some(&b'.');
    if decimal {
        *cursor += 1;
        let start = *cursor;
        while let Some(&digit @ b'0'..=b'9') = bytes.get(*cursor) {
            *cursor += 1;
            if let Some(next) = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(digit - b'0')))
            {
                value = next;
                scale = scale.checked_sub(1).expect("fraction scale overflow");
            } else {
                // The overflow helper consumes the tail without rounding
                // or changing the scale of the retained prefix.
                while bytes.get(*cursor).is_some_and(u8::is_ascii_digit) {
                    *cursor += 1;
                }
                break;
            }
        }
        if start == *cursor {
            return if start == bytes.len() { Eof } else { Invalid };
        }
    }
    if matches!(bytes.get(*cursor), Some(b'e' | b'E')) {
        return Exponent {
            significand: value,
            scale,
        };
    }
    if !decimal && scale == 0 {
        if !negative {
            return Unsigned(value);
        }
        if (1..=1 << 63).contains(&value) {
            return Signed((value as i64).wrapping_neg());
        }
    }
    scale_number(value, scale, negative)
}

/// Finish the numeric diagnostic, including discarded integer digits
/// and exponent syntax. Integer and fraction lengths must fit i32.
pub fn read_unit_numeric_payload(input: &str, cursor: &mut usize, negative: bool) -> UnitNumber {
    let parsed = read_scaled_number(input, cursor, negative);
    finish_exponent(input.as_bytes(), cursor, negative, parsed)
}

/// Continue from NumberStart. Ok carries an unexpected number, never a valid unit.
/// The cursor can stop inside a UTF-8 scalar on failure.
pub fn read_positioned_number(
    input: &str,
    cursor: &mut usize,
    negative: bool,
) -> Result<UnitNumber, NumberError> {
    use UnitNumber::*;
    let start = *cursor;
    let parsed = read_scaled_number(input, cursor, negative);
    // Before the exponent, Invalid after a valid integer means a bare
    // decimal point. Only the position helper sees the following byte.
    let peek = matches!(parsed, LeadingZero) || (matches!(parsed, Invalid) && *cursor - start > 1);
    let code = match finish_exponent(input.as_bytes(), cursor, negative, parsed) {
        Eof => 5,
        Invalid | LeadingZero => 13,
        OutOfRange => 14,
        value => return Ok(value),
    };
    Err(NumberError::at(input, *cursor + usize::from(peek), code))
}

/// Discriminants in the unexpected-value callback, distinct from parser tags.
#[derive(Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UnexpectedNumberKind {
    Unsigned = 1,
    Signed = 2,
    Float = 3,
}

/// Logical callback result. Line zero requests position repair.
#[derive(Debug, PartialEq, Eq)]
pub struct NumberDiagnostic<E> {
    pub error: E,
    pub line: usize,
    pub column: usize,
}

/// Continue from NumberStart through the invalid-type callback. The callback
/// receives the unchanged payload bits, including signed zero. Syntax and
/// range failures bypass it and keep their original positions.
pub fn diagnose_unit_number<E>(
    input: &str,
    cursor: &mut usize,
    negative: bool,
    invalid_type: impl FnOnce(UnexpectedNumberKind, u64) -> NumberDiagnostic<E>,
) -> Result<NumberDiagnostic<E>, NumberError> {
    use UnexpectedNumberKind as Kind;
    let (kind, bits) = match read_positioned_number(input, cursor, negative)? {
        UnitNumber::Unsigned(n) => (Kind::Unsigned, n),
        UnitNumber::Signed(n) => (Kind::Signed, n as u64),
        UnitNumber::Float(bits) => (Kind::Float, bits),
        _ => unreachable!("numeric continuation returned an unfinished value"),
    };
    let mut result = invalid_type(kind, bits);
    if result.line == 0 {
        (result.line, result.column) = json_position(&input.as_bytes()[..*cursor]);
    }
    Ok(result)
}

fn read_scaled_number(input: &str, cursor: &mut usize, negative: bool) -> UnitNumber {
    let bytes = input.as_bytes();
    match read_unit_number(input, cursor, negative) {
        UnitNumber::LongInteger(prefix) => {
            // The rejected digit still contributes one decimal place.
            let start = *cursor;
            while bytes.get(*cursor).is_some_and(u8::is_ascii_digit) {
                *cursor += 1;
            }
            let places = i32::try_from(*cursor - start).expect("integer scale overflow");
            number_suffix(bytes, cursor, negative, prefix, places)
        }
        other => other,
    }
}

fn finish_exponent(
    bytes: &[u8],
    cursor: &mut usize,
    negative: bool,
    parsed: UnitNumber,
) -> UnitNumber {
    let UnitNumber::Exponent { significand, scale } = parsed else {
        return parsed;
    };
    *cursor += 1;
    let decreasing = bytes.get(*cursor) == Some(&b'-');
    if matches!(bytes.get(*cursor), Some(b'+' | b'-')) {
        *cursor += 1;
    }
    let Some(&first) = bytes.get(*cursor) else {
        return UnitNumber::Eof;
    };
    *cursor += 1;
    if !first.is_ascii_digit() {
        return UnitNumber::Invalid;
    }
    let mut exponent = i32::from(first - b'0');
    while let Some(&digit @ b'0'..=b'9') = bytes.get(*cursor) {
        *cursor += 1;
        let Some(next) = exponent
            .checked_mul(10)
            .and_then(|v| v.checked_add(i32::from(digit - b'0')))
        else {
            if !decreasing && significand != 0 {
                return UnitNumber::OutOfRange;
            }
            while bytes.get(*cursor).is_some_and(u8::is_ascii_digit) {
                *cursor += 1;
            }
            return scale_number(0, 0, negative);
        };
        exponent = next;
    }
    let power = if decreasing { -exponent } else { exponent };
    scale_number(significand, scale.saturating_add(power), negative)
}

fn scale_number(value: u64, mut scale: i32, negative: bool) -> UnitNumber {
    let mut result = value as f64;
    if value != 0 {
        if scale > 308 {
            return UnitNumber::OutOfRange;
        }
        while scale < -308 && result != 0.0 {
            result /= 1e308;
            scale += 308;
        }
        if result != 0.0 {
            let factor = POWERS[scale.unsigned_abs() as usize];
            if scale < 0 {
                result /= factor;
            } else {
                result *= factor;
                if result.is_infinite() {
                    return UnitNumber::OutOfRange;
                }
            }
        }
    }
    UnitNumber::Float(if negative { -result } else { result }.to_bits())
}

// Independently rounded decimal literals. Repeated multiplication can
// produce a different divisor after the first inexact power.
const POWERS: [f64; 309] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28, 1e29, 1e30, 1e31, 1e32,
    1e33, 1e34, 1e35, 1e36, 1e37, 1e38, 1e39, 1e40, 1e41, 1e42, 1e43, 1e44, 1e45, 1e46, 1e47, 1e48,
    1e49, 1e50, 1e51, 1e52, 1e53, 1e54, 1e55, 1e56, 1e57, 1e58, 1e59, 1e60, 1e61, 1e62, 1e63, 1e64,
    1e65, 1e66, 1e67, 1e68, 1e69, 1e70, 1e71, 1e72, 1e73, 1e74, 1e75, 1e76, 1e77, 1e78, 1e79, 1e80,
    1e81, 1e82, 1e83, 1e84, 1e85, 1e86, 1e87, 1e88, 1e89, 1e90, 1e91, 1e92, 1e93, 1e94, 1e95, 1e96,
    1e97, 1e98, 1e99, 1e100, 1e101, 1e102, 1e103, 1e104, 1e105, 1e106, 1e107, 1e108, 1e109, 1e110,
    1e111, 1e112, 1e113, 1e114, 1e115, 1e116, 1e117, 1e118, 1e119, 1e120, 1e121, 1e122, 1e123,
    1e124, 1e125, 1e126, 1e127, 1e128, 1e129, 1e130, 1e131, 1e132, 1e133, 1e134, 1e135, 1e136,
    1e137, 1e138, 1e139, 1e140, 1e141, 1e142, 1e143, 1e144, 1e145, 1e146, 1e147, 1e148, 1e149,
    1e150, 1e151, 1e152, 1e153, 1e154, 1e155, 1e156, 1e157, 1e158, 1e159, 1e160, 1e161, 1e162,
    1e163, 1e164, 1e165, 1e166, 1e167, 1e168, 1e169, 1e170, 1e171, 1e172, 1e173, 1e174, 1e175,
    1e176, 1e177, 1e178, 1e179, 1e180, 1e181, 1e182, 1e183, 1e184, 1e185, 1e186, 1e187, 1e188,
    1e189, 1e190, 1e191, 1e192, 1e193, 1e194, 1e195, 1e196, 1e197, 1e198, 1e199, 1e200, 1e201,
    1e202, 1e203, 1e204, 1e205, 1e206, 1e207, 1e208, 1e209, 1e210, 1e211, 1e212, 1e213, 1e214,
    1e215, 1e216, 1e217, 1e218, 1e219, 1e220, 1e221, 1e222, 1e223, 1e224, 1e225, 1e226, 1e227,
    1e228, 1e229, 1e230, 1e231, 1e232, 1e233, 1e234, 1e235, 1e236, 1e237, 1e238, 1e239, 1e240,
    1e241, 1e242, 1e243, 1e244, 1e245, 1e246, 1e247, 1e248, 1e249, 1e250, 1e251, 1e252, 1e253,
    1e254, 1e255, 1e256, 1e257, 1e258, 1e259, 1e260, 1e261, 1e262, 1e263, 1e264, 1e265, 1e266,
    1e267, 1e268, 1e269, 1e270, 1e271, 1e272, 1e273, 1e274, 1e275, 1e276, 1e277, 1e278, 1e279,
    1e280, 1e281, 1e282, 1e283, 1e284, 1e285, 1e286, 1e287, 1e288, 1e289, 1e290, 1e291, 1e292,
    1e293, 1e294, 1e295, 1e296, 1e297, 1e298, 1e299, 1e300, 1e301, 1e302, 1e303, 1e304, 1e305,
    1e306, 1e307, 1e308,
];

impl UnitDiagnostic {
    /// Unpositioned invalid-type text for complete boolean and container
    /// diagnostics. Value syntax errors and unfinished parses have no such text.
    pub fn invalid_type_message(&self) -> Option<&'static str> {
        match self {
            Self::Boolean(true) => Some("invalid type: boolean `true`, expected unit"),
            Self::Boolean(false) => Some("invalid type: boolean `false`, expected unit"),
            Self::Sequence => Some("invalid type: sequence, expected unit"),
            Self::Map => Some("invalid type: map, expected unit"),
            Self::ExpectedValue | Self::NumberStart { .. } | Self::StringStart => None,
        }
    }
}

impl UnexpectedNumberKind {
    /// Format an integer callback payload without allocating. A float (including
    /// negative zero) needs the separate floating-point diagnostic formatter.
    pub fn integer_type_message(&self, bits: u64) -> Option<impl core::fmt::Display> {
        let signed = match self {
            Self::Signed => true,
            Self::Unsigned => false,
            Self::Float => return None,
        };
        Some(core::fmt::from_fn(move |out| {
            if signed {
                write!(
                    out,
                    "invalid type: integer `{}`, expected unit",
                    bits as i64
                )
            } else {
                write!(out, "invalid type: integer `{bits}`, expected unit")
            }
        }))
    }
}

impl UnexpectedNumberKind {
    /// Render the numeric invalid-type callback for a JSON unit variant.
    /// The parser rejects nonfinite numbers, but the callback itself accepts
    /// any binary64 payload, including signed infinities and NaNs.
    #[cfg(feature = "float-message")]
    pub fn unit_type_message(&self, bits: u64) -> impl core::fmt::Display {
        let integer = self.integer_type_message(bits);
        core::fmt::from_fn(move |out| match &integer {
            Some(message) => core::fmt::Display::fmt(message, out),
            None => {
                let mut buffer = zmij::Buffer::new();
                let text = buffer.format(f64::from_bits(bits));
                write!(out, "invalid type: floating point `{text}`, expected unit")
            }
        })
    }
}
