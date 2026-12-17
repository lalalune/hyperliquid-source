#![no_std]

//! Bounded chain-name enum codec for the observed node #115 wire names.
//!
//! This models exact names, declaration tags, tagged visitor success words,
//! and MessagePack fixstr output and capacity requests. Allocator results
//! and errors outside the selected visitor paths are outside this model.

extern crate alloc;

pub mod locus;
pub mod msgpack;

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

/// Compare the original bytes first. Only the unknown-variant diagnostic
/// uses replacement characters for malformed UTF-8.
fn visit_bytes(input: &[u8]) -> Result<ChainName, alloc::string::String> {
    ChainName::from_bytes(input).ok_or_else(|| {
        let spelling = alloc::string::String::from_utf8_lossy(input);
        alloc::string::ToString::to_string(&UnknownChainName(&spelling))
    })
}

impl From<&[u8]> for TaggedChain {
    fn from(input: &[u8]) -> Self {
        visit_bytes(input).map_or_else(Self::Message, Self::Name)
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
            Err(error) => Self::unknown(alloc::string::ToString::to_string(&error)),
        }
    }
}

impl From<&[u8]> for JsonChain {
    fn from(input: &[u8]) -> Self {
        visit_bytes(input).map_or_else(Self::unknown, Self::Name)
    }
}

impl JsonChain {
    fn unknown(message: alloc::string::String) -> Self {
        // The expected-name list ends in a backtick, so even an embedded
        // location cannot supply a trailing decimal column.
        Self::Error(alloc::boxed::Box::new(JsonChainError {
            code: 0,
            message: message.into_boxed_str(),
            line: 0,
            column: 0,
        }))
    }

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
/// Use read_next_chain_value to retain the depth and cursor on errors.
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

/// Includes diagnostics for numeric, boolean, string, sequence and map payloads.
/// Invalid UTF-8, invalid offsets, digit counter overflow and depth traps return None.
pub fn read_chain_value_detailed(
    input: &[u8],
    offset: usize,
    mut remaining: Option<u8>,
) -> Option<JsonValueRead> {
    read_name(input, offset, NameContext::Value(&mut remaining))
}

/// Read from a slice reader, committing the cursor on success and on
/// modeled errors. None as the depth disables the recursion limit.
/// A limit error consumes the final depth unit but leaves the brace.
/// An out-of-model return (including a zero-depth trap) commits nothing.
pub fn read_next_chain_value(
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
) -> Option<JsonValueRead> {
    let result = read_name(input, *cursor, NameContext::Value(remaining))?;
    *cursor = match &result {
        JsonValueRead::Chain(key) => key.cursor,
        JsonValueRead::InvalidType { cursor, .. } => *cursor,
    };
    Some(result)
}

enum NameContext<'a> {
    Payload,
    PlainKey,
    Key,
    Value(&'a mut Option<u8>),
}

// Reproduce the JSON formatter's fixed/scientific thresholds. Rust's
// shortest formatting can round halfway cases upward. Re-round at that
// precision with ties to even, keeping only round-tripping candidates.
fn finite_text(value: f64) -> alloc::string::String {
    let shortest = alloc::format!("{value:e}");
    let (mantissa, exponent) = shortest.split_once('e').unwrap();
    let exponent: i32 = exponent.parse().unwrap();
    let precision = mantissa.split_once('.').map_or(0, |(_, tail)| tail.len());
    let rounded = alloc::format!("{value:.precision$e}");
    let canonical = if rounded.parse::<f64>() == Ok(value) {
        rounded
    } else {
        shortest
    };
    let (digits, power) = canonical.split_once('e').unwrap();
    if !(-5..=15).contains(&exponent) {
        return if exponent > 0 {
            alloc::format!("{digits}e+{power}")
        } else {
            canonical
        };
    }
    let places = (precision as i32 - exponent).max(1) as usize;
    let fixed = alloc::format!("{value:.places$}");
    if fixed.parse::<f64>() == Ok(value) {
        fixed
    } else {
        alloc::format!("{value}")
    }
}

enum Numeric {
    Float(usize, f64),
    Syntax(usize, usize, bool),
}

fn scaled(at: usize, magnitude: u64, mut scale: i32) -> Numeric {
    // Each factor is rounded once, independently of adjacent powers.
    const POWERS: [f64; 309] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17, 1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28, 1e29, 1e30, 1e31,
        1e32, 1e33, 1e34, 1e35, 1e36, 1e37, 1e38, 1e39, 1e40, 1e41, 1e42, 1e43, 1e44, 1e45, 1e46,
        1e47, 1e48, 1e49, 1e50, 1e51, 1e52, 1e53, 1e54, 1e55, 1e56, 1e57, 1e58, 1e59, 1e60, 1e61,
        1e62, 1e63, 1e64, 1e65, 1e66, 1e67, 1e68, 1e69, 1e70, 1e71, 1e72, 1e73, 1e74, 1e75, 1e76,
        1e77, 1e78, 1e79, 1e80, 1e81, 1e82, 1e83, 1e84, 1e85, 1e86, 1e87, 1e88, 1e89, 1e90, 1e91,
        1e92, 1e93, 1e94, 1e95, 1e96, 1e97, 1e98, 1e99, 1e100, 1e101, 1e102, 1e103, 1e104, 1e105,
        1e106, 1e107, 1e108, 1e109, 1e110, 1e111, 1e112, 1e113, 1e114, 1e115, 1e116, 1e117, 1e118,
        1e119, 1e120, 1e121, 1e122, 1e123, 1e124, 1e125, 1e126, 1e127, 1e128, 1e129, 1e130, 1e131,
        1e132, 1e133, 1e134, 1e135, 1e136, 1e137, 1e138, 1e139, 1e140, 1e141, 1e142, 1e143, 1e144,
        1e145, 1e146, 1e147, 1e148, 1e149, 1e150, 1e151, 1e152, 1e153, 1e154, 1e155, 1e156, 1e157,
        1e158, 1e159, 1e160, 1e161, 1e162, 1e163, 1e164, 1e165, 1e166, 1e167, 1e168, 1e169, 1e170,
        1e171, 1e172, 1e173, 1e174, 1e175, 1e176, 1e177, 1e178, 1e179, 1e180, 1e181, 1e182, 1e183,
        1e184, 1e185, 1e186, 1e187, 1e188, 1e189, 1e190, 1e191, 1e192, 1e193, 1e194, 1e195, 1e196,
        1e197, 1e198, 1e199, 1e200, 1e201, 1e202, 1e203, 1e204, 1e205, 1e206, 1e207, 1e208, 1e209,
        1e210, 1e211, 1e212, 1e213, 1e214, 1e215, 1e216, 1e217, 1e218, 1e219, 1e220, 1e221, 1e222,
        1e223, 1e224, 1e225, 1e226, 1e227, 1e228, 1e229, 1e230, 1e231, 1e232, 1e233, 1e234, 1e235,
        1e236, 1e237, 1e238, 1e239, 1e240, 1e241, 1e242, 1e243, 1e244, 1e245, 1e246, 1e247, 1e248,
        1e249, 1e250, 1e251, 1e252, 1e253, 1e254, 1e255, 1e256, 1e257, 1e258, 1e259, 1e260, 1e261,
        1e262, 1e263, 1e264, 1e265, 1e266, 1e267, 1e268, 1e269, 1e270, 1e271, 1e272, 1e273, 1e274,
        1e275, 1e276, 1e277, 1e278, 1e279, 1e280, 1e281, 1e282, 1e283, 1e284, 1e285, 1e286, 1e287,
        1e288, 1e289, 1e290, 1e291, 1e292, 1e293, 1e294, 1e295, 1e296, 1e297, 1e298, 1e299, 1e300,
        1e301, 1e302, 1e303, 1e304, 1e305, 1e306, 1e307, 1e308,
    ];
    let mut value = magnitude as f64;
    while scale < -308 && value != 0.0 {
        value /= POWERS[308];
        scale += 308;
    }
    if value != 0.0 {
        if scale > 308 {
            return Numeric::Syntax(at, 14, false);
        }
        if scale < 0 {
            value /= POWERS[(-scale) as usize];
        } else {
            value *= POWERS[scale as usize];
        }
    }
    if value.is_infinite() {
        Numeric::Syntax(at, 14, false)
    } else {
        Numeric::Float(at, value)
    }
}

fn extend_significand(magnitude: u64, digit: u8) -> Option<u64> {
    magnitude
        .checked_mul(10)?
        .checked_add(u64::from(digit - b'0'))
}

fn number_suffix(input: &[u8], mut at: usize, mut magnitude: u64) -> Option<Numeric> {
    // A digit at entry is the first one that did not fit. The long
    // integer path counts discarded places without rounding the prefix.
    let mut scale = 0i32;
    while input.get(at).is_some_and(u8::is_ascii_digit) {
        scale = scale.checked_add(1)?;
        at += 1;
    }
    if input.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        while let Some(&digit @ b'0'..=b'9') = input.get(at) {
            let Some(next) = extend_significand(magnitude, digit) else {
                // Discarded fractional digits advance only the cursor.
                while input.get(at).is_some_and(u8::is_ascii_digit) {
                    at += 1;
                }
                break;
            };
            magnitude = next;
            scale = scale.checked_sub(1)?;
            at += 1;
        }
        if at == start {
            return Some(Numeric::Syntax(
                at,
                if at == input.len() { 5 } else { 13 },
                true,
            ));
        }
    }
    if !matches!(input.get(at), Some(b'e' | b'E')) {
        return Some(scaled(at, magnitude, scale));
    }
    at += 1;
    let decreasing = input.get(at) == Some(&b'-');
    if matches!(input.get(at), Some(b'+' | b'-')) {
        at += 1;
    }
    match input.get(at) {
        None => return Some(Numeric::Syntax(at, 5, false)),
        Some(b'0'..=b'9') => {}
        Some(_) => return Some(Numeric::Syntax(at + 1, 13, false)),
    }
    let mut exponent = 0i32;
    while let Some(&digit @ b'0'..=b'9') = input.get(at) {
        at += 1;
        let Some(next) = exponent
            .checked_mul(10)
            .and_then(|x| x.checked_add(i32::from(digit - b'0')))
        else {
            if !decreasing && magnitude != 0 {
                return Some(Numeric::Syntax(at, 14, false));
            }
            while input.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            return Some(Numeric::Float(at, 0.0));
        };
        exponent = next;
    }
    Some(scaled(
        at,
        magnitude,
        scale.saturating_add(if decreasing { -exponent } else { exponent }),
    ))
}

/// Write the two initialized result bytes of the Locus field visitor.
/// Byte zero marks success. Byte one selects the map arm, with 16 for
/// an unrecognized field. The chain arm is index 5.
#[inline(never)]
pub fn locus_field<'a>(out: &'a mut [u8; 2], key: &str) -> &'a mut [u8; 2] {
    out[1] = match key {
        "ctx" => 0,
        "cls" => 1,
        "scl" => 2,
        "ftr" => 3,
        "ust" => 4,
        "chn" => 5,
        "pdl" => 6,
        "uaR" => 7,
        "blp" => 8,
        "qus" => 9,
        "ctr" => 10,
        "uac" => 11,
        "vlt" => 12,
        "hcm" => 13,
        "pmu" => 14,
        "msc" => 15,
        _ => 16,
    };
    out[0] = 0;
    out
}

/// Outcome at the enclosing map's decoded field dispatch.
#[derive(Debug, Eq, PartialEq)]
pub enum ChainFieldRead {
    Other,
    Duplicate(&'static str),
    Value(JsonValueRead),
}

/// Start immediately after a decoded map key. Only the "chn" arm is
/// handled. On success leave the next separator for the enclosing map.
/// Duplicate errors carry the message before outer position correction.
pub fn read_chain_field(
    key: &str,
    input: &[u8],
    cursor: &mut usize,
    remaining: &mut Option<u8>,
    slot: &mut Option<ChainName>,
) -> Option<ChainFieldRead> {
    use ChainFieldRead::*;
    if *cursor > input.len() {
        return None;
    }
    if locus_field(&mut [0; 2], key)[1] != 5 {
        return Some(Other);
    }
    if slot.is_some() {
        return Some(Duplicate("duplicate field `chn`"));
    }
    let mut at = skip(input, *cursor);
    if input.get(at) != Some(&b':') {
        let peek = at < input.len();
        let (line, column) = reader_position(&input[..at + usize::from(peek)]);
        *cursor = at;
        return Some(Value(JsonValueRead::Chain(JsonChainKey {
            cursor: at,
            result: Err(JsonKeyError::Syntax {
                code: if peek { 6 } else { 3 },
                line,
                column,
            }),
        })));
    }
    at += 1;
    let result = read_next_chain_value(input, &mut at, remaining)?;
    *cursor = at;
    if let JsonValueRead::Chain(JsonChainKey {
        result: Ok(name), ..
    }) = &result
    {
        *slot = Some(*name);
    }
    Some(Value(result))
}

fn skip(input: &[u8], mut at: usize) -> usize {
    while matches!(input.get(at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        at += 1;
    }
    at
}

// Shared reader after consuming the opening quote. Syntax errors carry
// the consumed position. Invalid UTF-8 stays outside this projection.
fn quoted_text(
    input: &[u8],
    mut cursor: usize,
    plain: bool,
) -> Option<(usize, Result<alloc::borrow::Cow<'_, str>, usize>)> {
    use alloc::borrow::Cow;
    let mut start = cursor;
    let mut scratch = alloc::vec::Vec::new();
    loop {
        match input.get(cursor) {
            None => return Some((cursor, Err(4))),
            Some(b'\\') => {
                if plain {
                    return None;
                }
                scratch.extend_from_slice(&input[start..cursor]);
                cursor += 1;
                let Some(&byte) = input.get(cursor) else {
                    return Some((cursor, Err(4)));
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
                            Err(code) => return Some((cursor, Err(code))),
                        };
                        scratch.extend_from_slice(scalar.encode_utf8(&mut [0; 4]).as_bytes());
                        start = cursor;
                        continue;
                    }
                    _ => return Some((cursor, Err(12))),
                };
                scratch.push(decoded);
                start = cursor;
            }
            Some(b'"') => break,
            Some(0..=31) => return Some((cursor + 1, Err(16))),
            _ => cursor += 1,
        }
    }
    let tail = &input[start..cursor];
    let text = if scratch.is_empty() {
        Cow::Borrowed(core::str::from_utf8(tail).ok()?)
    } else {
        scratch.extend_from_slice(tail);
        Cow::Owned(alloc::string::String::from_utf8(scratch).ok()?)
    };
    Some((cursor + 1, Ok(text)))
}

fn read_name(input: &[u8], offset: usize, mut context: NameContext<'_>) -> Option<JsonValueRead> {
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
    if let (NameContext::Value(remaining), Some(b'{')) = (&mut context, input.get(cursor)) {
        match remaining {
            Some(0) => return None,
            // Only the limit exit bypasses restoration on normal returns.
            Some(depth @ 1) => {
                *depth = 0;
                return syntax(cursor, 24, true);
            }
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
                    let Some(next) = extend_significand(magnitude, digit) else {
                        break;
                    };
                    magnitude = next;
                    cursor += 1;
                }
                if matches!(input.get(cursor), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
                    return match number_suffix(input, cursor, magnitude)? {
                        Numeric::Syntax(at, code, peek) => syntax(at, code, peek),
                        Numeric::Float(at, x) => invalid(
                            at,
                            format_args!(
                                "floating point `{}`",
                                finite_text(if negative { -x } else { x })
                            ),
                        ),
                    };
                }
                if negative {
                    // The target tests the sign bit after wrapping negation.
                    let signed = magnitude.wrapping_neg() as i64;
                    if signed >= 0 {
                        return invalid(
                            cursor,
                            format_args!("floating point `{}`", finite_text(-(magnitude as f64))),
                        );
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
    let (after, text) = quoted_text(input, cursor, matches!(context, NameContext::PlainKey))?;
    cursor = after;
    let spelling = match &text {
        Ok(s) => s.as_ref(),
        Err(code) => return syntax(cursor, *code, false),
    };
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


/// Serde-compatible unknown-variant error payload matching node #115 `0x14be079 -> 0x14a1970`
/// (`serde::de::Error::unknown_variant` with `.data.rel.ro` slice `0x63f8748` of length 4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownVariantError {
    received: alloc::string::String,
}

impl UnknownVariantError {
    pub fn new(received: &str) -> Self {
        Self {
            received: alloc::string::String::from(received),
        }
    }

    pub fn received(&self) -> &str {
        &self.received
    }

    pub const fn expected() -> &'static [&'static str] {
        ChainName::EXPECTED_VARIANTS
    }
}

impl core::fmt::Display for UnknownVariantError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "unknown variant `{}`, expected one of `Local`, `Sandbox`, `Testnet`, `Mainnet`",
            self.received.escape_debug()
        )
    }
}

impl ChainName {
    /// Exact variant slice table pinned at node #115 `.data.rel.ro` `0x63f8748` (len = 4).
    pub const EXPECTED_VARIANTS: &'static [&'static str] =
        &["Local", "Sandbox", "Testnet", "Mainnet"];

    /// Exact visitor matching node #115 `0x14be010`: returns `Ok(variant)` on the four
    /// canonical spellings and `Err(UnknownVariantError)` matching `serde::de::Error::unknown_variant`
    /// otherwise.
    pub fn visit_str_result(input: &str) -> Result<Self, UnknownVariantError> {
        match input {
            "Local" => Ok(Self::Local),
            "Sandbox" => Ok(Self::Sandbox),
            "Testnet" => Ok(Self::Testnet),
            "Mainnet" => Ok(Self::Mainnet),
            other => Err(UnknownVariantError::new(other)),
        }
    }

    /// Encode MessagePack fixstr into `out` performing the exact two-step reserve sequence
    /// (1-byte fixstr marker then UTF-8 payload bytes) matching `#115` `rmp_serde` growth sites.
    pub fn encode_fixstr_into(self, out: &mut alloc::vec::Vec<u8>) {
        let name = match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        };
        let bytes = name.as_bytes();
        out.reserve(1);
        out.push(0xa0 | (bytes.len() as u8));
        out.reserve(bytes.len());
        out.extend_from_slice(bytes);
    }
}
