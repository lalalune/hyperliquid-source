#![no_std]

//! Bounded chain-name enum codec for the observed node #115 wire names.
//!
//! This models exact names, declaration tags, tagged visitor success words,
//! and MessagePack fixstr output and capacity requests. Allocator results
//! and errors outside the selected visitor paths are outside this model.

extern crate alloc;

/// Chain-name enum in the observed tag order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ChainName {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

/// Requested byte capacities on successful growth, in write order.
/// A missing request means the existing allocation suffices at that step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixstrGrowth {
    pub marker: Option<usize>,
    pub payload: Option<usize>,
}

impl ChainName {
    /// Predict the two reserve sites without allocating. The marker is committed
    /// before checking space for the name, so either or both sites can grow.
    /// Returns None for invalid Vec metadata or a request beyond the byte layout
    /// limit. This does not predict allocator failure or model a native panic.
    pub fn fixstr_growth(self, len: usize, capacity: usize) -> Option<FixstrGrowth> {
        if len > capacity || capacity > isize::MAX as usize {
            return None;
        }
        let mut cap = capacity;
        let mut reserve = |needed: usize| {
            if needed <= cap {
                return Some(None);
            }
            cap = needed.max(cap * 2).max(8);
            (cap <= isize::MAX as usize).then_some(Some(cap))
        };
        let marker = reserve(len + 1)?;
        let payload = reserve(len + 1 + self.name().len())?;
        Some(FixstrGrowth { marker, payload })
    }

    pub const ALL: [Self; 4] = [Self::Local, Self::Sandbox, Self::Testnet, Self::Mainnet];

    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        }
    }

    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Local),
            1 => Some(Self::Sandbox),
            2 => Some(Self::Testnet),
            3 => Some(Self::Mainnet),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::from_bytes(name.as_bytes())
    }

    /// Exact visitor comparison before error construction. Arbitrary bytes
    /// here do not imply that a particular upstream decoder accepts them.
    pub fn from_bytes(name: &[u8]) -> Option<Self> {
        match name {
            b"Local" => Some(Self::Local),
            b"Sandbox" => Some(Self::Sandbox),
            b"Testnet" => Some(Self::Testnet),
            b"Mainnet" => Some(Self::Mainnet),
            _ => None,
        }
    }

    /// Tagged visitor success word observed in the target.
    pub const fn tagged_result_word(self) -> u64 {
        0x09 | ((self as u64) << 8)
    }

    /// Append the observed MessagePack fixstr representation to `output`.
    pub fn append_msgpack_fixstr(self, output: &mut alloc::vec::Vec<u8>) {
        let bytes = self.name().as_bytes();
        output.push(0xa0 | bytes.len() as u8);
        output.extend_from_slice(bytes);
    }
}

/// Rejected UTF-8 spelling, borrowed until the diagnostic is formatted.
/// This models the shared message before any decoder-specific context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownChainName<'a>(&'a str);

impl<'a> TryFrom<&'a str> for ChainName {
    type Error = UnknownChainName<'a>;

    fn try_from(input: &'a str) -> Result<Self, Self::Error> {
        Self::from_name(input).ok_or(UnknownChainName(input))
    }
}

impl core::fmt::Display for UnknownChainName<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown variant `{}`, expected one of ", self.0)?;
        for (i, chain) in ChainName::ALL.iter().enumerate() {
            if i != 0 {
                f.write_str(", ")?;
            }
            write!(f, "`{}`", chain.name())?;
        }
        Ok(())
    }
}

/// The two observed outcomes of the MessagePack string visitor.
/// Other decoder errors and the outer deserializer are outside this type.
#[repr(u8)]
#[derive(Debug, Eq, PartialEq)]
pub enum TaggedChain {
    Message(alloc::string::String) = 6,
    Name(ChainName) = 9,
}

impl From<&str> for TaggedChain {
    fn from(input: &str) -> Self {
        match ChainName::try_from(input) {
            Ok(name) => Self::Name(name),
            Err(error) => Self::Message(alloc::string::ToString::to_string(&error)),
        }
    }
}

/// JSON string visitor result before the enclosing decoder supplies a position.
#[repr(u8)]
#[derive(Debug, Eq, PartialEq)]
pub enum JsonChain {
    Name(ChainName) = 0,
    Error(alloc::boxed::Box<JsonChainError>) = 1,
}

/// Observed message case only. No other JSON error codes are modeled.
#[repr(C)]
#[derive(Debug, Eq, PartialEq)]
pub struct JsonChainError {
    pub code: usize,
    pub message: alloc::boxed::Box<str>,
    pub line: usize,
    pub column: usize,
}

impl From<&str> for JsonChain {
    fn from(input: &str) -> Self {
        match ChainName::try_from(input) {
            Ok(name) => Self::Name(name),
            // The expected-name list always ends in a backtick. Even if
            // input contains a location, the whole message cannot end in
            // the decimal column required by the JSON error constructor.
            Err(error) => Self::Error(alloc::boxed::Box::new(JsonChainError {
                code: 0,
                message: alloc::string::ToString::to_string(&error).into_boxed_str(),
                line: 0,
                column: 0,
            })),
        }
    }
}

impl JsonChain {
    /// Finish a slice-reader visit using the raw input through the closing
    /// quote. Columns count bytes since the last LF, including escape bytes.
    #[must_use]
    pub fn with_reader_position(self, consumed: &[u8]) -> Self {
        let Self::Error(error) = self else {
            return self;
        };
        if error.line != 0 {
            return Self::Error(error);
        }
        let (line, column) = reader_position(consumed);
        Self::Error(alloc::boxed::Box::new(JsonChainError {
            line,
            column,
            ..*error
        }))
    }
}

fn reader_position(consumed: &[u8]) -> (usize, usize) {
    let mut line = 1;
    let mut start = 0;
    for (index, &byte) in consumed.iter().enumerate() {
        if byte == b'\n' {
            line += 1;
            start = index + 1;
        }
    }
    (line, consumed.len() - start)
}

/// Outcome of reading a chain key, including the next unread byte on failure.
#[derive(Debug, Eq, PartialEq)]
pub struct JsonChainKey {
    pub cursor: usize,
    pub result: Result<ChainName, JsonKeyError>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum JsonKeyError {
    Unknown(alloc::boxed::Box<JsonChainError>),
    Syntax {
        code: usize,
        line: usize,
        column: usize,
    },
}

/// Read an unescaped UTF-8 key at a byte offset, including its colon.
/// Returns None outside the model (invalid offset, escape or non-UTF-8 name).
/// A syntax error can point one byte beyond the last consumed byte.
pub fn read_plain_chain_key(input: &[u8], offset: usize) -> Option<JsonChainKey> {
    read_name(input, offset, NameContext::PlainKey)?.key()
}

/// Read a UTF-8 chain key, decoding JSON escapes in the spelling.
/// Returns None for invalid offsets or non-UTF-8 spellings.
pub fn read_chain_key(input: &[u8], offset: usize) -> Option<JsonChainKey> {
    read_name(input, offset, NameContext::Key)?.key()
}

/// Read a quoted chain name or a single-entry object with a null payload.
/// This entry point assumes unrestricted depth. Invalid offsets, invalid
/// UTF-8 names and typed payload diagnostics are outside the model.
pub fn read_chain_value(input: &[u8], offset: usize) -> Option<JsonChainKey> {
    read_chain_value_with_depth(input, offset, None)
}

/// Project the result and cursor with an optional remaining recursion
/// budget. A zero budget on object entry would trap in the target.
/// Changes to the reader's depth field are outside this projection.
pub fn read_chain_value_with_depth(
    input: &[u8],
    offset: usize,
    remaining: Option<u8>,
) -> Option<JsonChainKey> {
    read_chain_value_detailed(input, offset, remaining)?.key()
}

/// Complete value result within the supported token set. Keep wrong-type
/// messages distinct from unknown chain names, even though both use code 0.
#[derive(Debug, Eq, PartialEq)]
pub enum JsonValueRead {
    Chain(JsonChainKey),
    InvalidType {
        cursor: usize,
        error: alloc::boxed::Box<JsonChainError>,
    },
}

impl JsonValueRead {
    fn key(self) -> Option<JsonChainKey> {
        match self {
            Self::Chain(key) => Some(key),
            Self::InvalidType { .. } => None,
        }
    }
}

/// Includes diagnostics for integer, boolean, string, sequence and map payloads.
/// Finite floats, long significands exceeding u64, invalid UTF-8, invalid offsets and depth traps return None.
pub fn read_chain_value_detailed(
    input: &[u8],
    offset: usize,
    remaining: Option<u8>,
) -> Option<JsonValueRead> {
    read_name(input, offset, NameContext::Value(remaining))
}

enum NameContext {
    Payload,
    PlainKey,
    Key,
    Value(Option<u8>),
}

// Entered at '.', 'e' or 'E'. Finite float formatting and the long
// significand helper are outside the supported diagnostic paths.
fn number_suffix_error(
    input: &[u8],
    mut at: usize,
    mut magnitude: u64,
) -> Option<(usize, usize, bool)> {
    let mut places = 0i32;
    if input[at] == b'.' {
        at += 1;
        while let Some(&digit @ b'0'..=b'9') = input.get(at) {
            magnitude = magnitude
                .checked_mul(10)?
                .checked_add(u64::from(digit - b'0'))?;
            places = places.checked_add(1)?;
            at += 1;
        }
        if places == 0 {
            return Some((at, if at == input.len() { 5 } else { 13 }, true));
        }
        if !matches!(input.get(at), Some(b'e' | b'E')) {
            return None;
        }
    }
    at += 1;
    let decreasing = input.get(at) == Some(&b'-');
    if matches!(input.get(at), Some(b'+' | b'-')) {
        at += 1;
    }
    match input.get(at) {
        None => return Some((at, 5, false)),
        Some(b'0'..=b'9') => {}
        Some(_) => return Some((at + 1, 13, false)),
    }
    if decreasing || magnitude == 0 {
        return None;
    }
    let mut exponent = 0i32;
    while let Some(&digit @ b'0'..=b'9') = input.get(at) {
        at += 1;
        let Some(next) = exponent
            .checked_mul(10)
            .and_then(|x| x.checked_add(i32::from(digit - b'0')))
        else {
            // The digit overflowing i32 is committed. Later digits remain unread.
            return Some((at, 14, false));
        };
        exponent = next;
    }
    // Even u64::MAX times 10^288 is finite. Use the same rounded
    // binary64 factors as the target for the remaining boundary cases.
    const POWERS: [f64; 20] = [
        1e289, 1e290, 1e291, 1e292, 1e293, 1e294, 1e295, 1e296, 1e297, 1e298, 1e299, 1e300, 1e301,
        1e302, 1e303, 1e304, 1e305, 1e306, 1e307, 1e308,
    ];
    let scale = exponent - places;
    let overflow = match scale {
        ..=288 => false,
        289..=308 => (magnitude as f64 * POWERS[(scale - 289) as usize]).is_infinite(),
        _ => true,
    };
    overflow.then_some((at, 14, false))
}

fn read_name(input: &[u8], offset: usize, context: NameContext) -> Option<JsonValueRead> {
    fn skip(input: &[u8], mut at: usize) -> usize {
        while matches!(input.get(at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            at += 1;
        }
        at
    }
    let invalid = |cursor: usize, actual: core::fmt::Arguments<'_>| {
        let (line, column) = reader_position(&input[..cursor]);
        Some(JsonValueRead::InvalidType {
            cursor,
            error: alloc::boxed::Box::new(JsonChainError {
                code: 0,
                message: alloc::format!("invalid type: {actual}, expected unit").into_boxed_str(),
                line,
                column,
            }),
        })
    };
    let syntax = |cursor: usize, code, peek| {
        let end = if peek && cursor < input.len() {
            cursor + 1
        } else {
            cursor
        };
        let (line, column) = reader_position(&input[..end]);
        Some(JsonValueRead::Chain(JsonChainKey {
            cursor,
            result: Err(JsonKeyError::Syntax { code, line, column }),
        }))
    };
    if offset > input.len() {
        return None;
    }
    let mut cursor = skip(input, offset);
    let value = matches!(context, NameContext::Value(_));
    if let (NameContext::Value(remaining), Some(b'{')) = (&context, input.get(cursor)) {
        match remaining {
            Some(0) => return None,
            Some(1) => return syntax(cursor, 24, true),
            _ => {}
        }
        let key = read_chain_key(input, cursor + 1)?;
        if key.result.is_err() {
            return Some(JsonValueRead::Chain(key));
        }
        cursor = skip(input, key.cursor);
        let literal: &[u8] = match input.get(cursor) {
            None => return syntax(cursor, 5, true),
            Some(b'n') => b"null",
            Some(b't') => b"true",
            Some(b'f') => b"false",
            Some(b'"') => return read_name(input, cursor, NameContext::Payload),
            Some(b'[') => return invalid(cursor, format_args!("sequence")),
            Some(b'{') => return invalid(cursor, format_args!("map")),
            Some(b'-' | b'0'..=b'9') => {
                let negative = input[cursor] == b'-';
                cursor += usize::from(negative);
                let Some(&first) = input.get(cursor) else {
                    return syntax(cursor, 5, false);
                };
                cursor += 1;
                if !first.is_ascii_digit() {
                    return syntax(cursor, 13, false);
                }
                let mut magnitude = u64::from(first - b'0');
                while let Some(&digit @ b'0'..=b'9') = input.get(cursor) {
                    if first == b'0' {
                        return syntax(cursor, 13, true);
                    }
                    magnitude = magnitude
                        .checked_mul(10)?
                        .checked_add(u64::from(digit - b'0'))?;
                    cursor += 1;
                }
                if matches!(input.get(cursor), Some(b'.' | b'e' | b'E')) {
                    let (at, code, peek) = number_suffix_error(input, cursor, magnitude)?;
                    return syntax(at, code, peek);
                }
                if negative {
                    // The target tests the sign bit after wrapping negation.
                    let signed = magnitude.wrapping_neg() as i64;
                    if signed >= 0 {
                        return None;
                    }
                    return invalid(cursor, format_args!("integer `{signed}`"));
                }
                return invalid(cursor, format_args!("integer `{magnitude}`"));
            }
            _ => return syntax(cursor, 10, true),
        };
        cursor += 1;
        for expected in &literal[1..] {
            let Some(actual) = input.get(cursor) else {
                return syntax(cursor, 5, false);
            };
            cursor += 1;
            if actual != expected {
                return syntax(cursor, 9, false);
            }
        }
        if literal != b"null" {
            return invalid(cursor, format_args!("boolean `{}`", literal == b"true"));
        }
        cursor = skip(input, cursor);
        return match input.get(cursor) {
            Some(b'}') => Some(JsonValueRead::Chain(JsonChainKey {
                cursor: cursor + 1,
                ..key
            })),
            None => syntax(cursor, 3, false),
            _ => syntax(cursor, 10, false),
        };
    }
    match input.get(cursor) {
        None if value => return syntax(cursor, 5, true),
        Some(byte) if value && *byte != b'"' => return syntax(cursor, 10, true),
        None => return syntax(cursor, 3, true),
        Some(b'}') => return syntax(cursor, 10, true),
        Some(b'"') => cursor += 1,
        _ => return syntax(cursor, 17, true),
    }
    let mut start = cursor;
    let mut scratch = alloc::vec::Vec::new();
    loop {
        match input.get(cursor) {
            None => return syntax(cursor, 4, false),
            Some(b'\\') => {
                if matches!(context, NameContext::PlainKey) {
                    return None;
                }
                scratch.extend_from_slice(&input[start..cursor]);
                cursor += 1;
                let Some(&byte) = input.get(cursor) else {
                    return syntax(cursor, 4, false);
                };
                cursor += 1;
                let decoded = match byte {
                    b'"' | b'/' | b'\\' => byte,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        let scalar = match unicode_escape(input, &mut cursor) {
                            Ok(value) => value,
                            Err(code) => return syntax(cursor, code, false),
                        };
                        scratch.extend_from_slice(scalar.encode_utf8(&mut [0; 4]).as_bytes());
                        start = cursor;
                        continue;
                    }
                    _ => return syntax(cursor, 12, false),
                };
                scratch.push(decoded);
                start = cursor;
            }
            Some(b'"') => break,
            Some(0..=31) => return syntax(cursor + 1, 16, false),
            _ => cursor += 1,
        }
    }
    let tail = &input[start..cursor];
    let spelling = core::str::from_utf8(if scratch.is_empty() {
        tail
    } else {
        scratch.extend_from_slice(tail);
        &scratch
    })
    .ok()?;
    cursor += 1;
    if matches!(context, NameContext::Payload) {
        return invalid(cursor, format_args!("string {spelling:?}"));
    }
    let name = match JsonChain::from(spelling).with_reader_position(&input[..cursor]) {
        JsonChain::Name(name) => name,
        JsonChain::Error(error) => {
            return Some(JsonValueRead::Chain(JsonChainKey {
                cursor,
                result: Err(JsonKeyError::Unknown(error)),
            }))
        }
    };
    if value {
        return Some(JsonValueRead::Chain(JsonChainKey {
            cursor,
            result: Ok(name),
        }));
    }
    cursor = skip(input, cursor);
    match input.get(cursor) {
        Some(b':') => Some(JsonValueRead::Chain(JsonChainKey {
            cursor: cursor + 1,
            result: Ok(name),
        })),
        None => syntax(cursor, 3, true),
        _ => syntax(cursor, 6, true),
    }
}

// Cursor starts immediately after the 'u'. The reader commits a whole
// quartet before validating digits, even if its first byte is invalid.
fn unicode_escape(input: &[u8], cursor: &mut usize) -> Result<char, usize> {
    fn unit(input: &[u8], cursor: &mut usize) -> Result<u32, usize> {
        let tail = &input[*cursor..];
        *cursor += tail.len().min(4);
        let digits = tail.get(..4).ok_or(4usize)?;
        digits.iter().try_fold(0, |n, &b| {
            let digit = char::from(b).to_digit(16).ok_or(12usize)?;
            Ok((n << 4) | digit)
        })
    }

    let first = unit(input, cursor)?;
    if !(0xd800..=0xdbff).contains(&first) {
        return char::from_u32(first).ok_or(20);
    }
    for expected in b"\\u" {
        let found = input.get(*cursor).ok_or(4usize)?;
        *cursor += 1;
        if found != expected {
            return Err(23);
        }
    }
    let second = unit(input, cursor)?;
    if !(0xdc00..=0xdfff).contains(&second) {
        return Err(20);
    }
    char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)).ok_or(20)
}
