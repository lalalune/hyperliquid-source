#![no_std]

//! Safe logical projection of the node #115 leaf at `0x179b360`.
//!
//! Includes the seven-byte pseudo-header dispatch leading to this leaf
//! in the caller at `0x17985c0`. Original Rust signatures are unknown.

/// Returns the value encoded by exactly three ASCII decimal digits, or zero.
///
/// The first digit must be `1` through `9`; the other two must be `0` through
/// `9`. Any other slice length or byte sequence returns zero. This describes
/// the observed value relation, not the original function ABI.
pub fn parse_three_digit_ascii(input: &[u8]) -> u32 {
    if input.len() != 3 {
        return 0;
    }

    let first = input[0];
    let second = input[1];
    let third = input[2];
    if !(b'1'..=b'9').contains(&first) || !second.is_ascii_digit() || !third.is_ascii_digit() {
        return 0;
    }

    u32::from(first - b'0') * 100 + u32::from(second - b'0') * 10 + u32::from(third - b'0')
}

/// Result of the seven-byte pseudo-header branch. Method and scheme
/// require separate value parsers, so their results are left unresolved.
#[derive(Debug, PartialEq, Eq)]
pub enum SevenByteHeader {
    Method,
    Scheme,
    Status(u16),
    InvalidValue,
    UnknownName,
}

/// Project the length-seven dispatch at 0x17987cc. Other lengths and
/// ordinary names take separate paths outside this projection.
pub fn seven_byte_header(name: &[u8], value: &[u8]) -> Option<SevenByteHeader> {
    use SevenByteHeader::*;
    if name.len() != 7 || name[0] != b':' {
        return None;
    }
    Some(match name {
        b":method" => Method,
        b":scheme" => Scheme,
        b":status" => match parse_three_digit_ascii(value) {
            0 => InvalidValue,
            code => Status(code as u16), // bounded by 999
        },
        _ => UnknownName,
    })
}

impl SevenByteHeader {
    /// Apply only the observed payload and tag writes before cleanup.
    /// Unresolved branches leave the buffer untouched.
    pub fn write_fields(&self, out: &mut [u8; 65]) {
        use SevenByteHeader::*;
        match self {
            Method | Scheme => return,
            Status(code) => out[..2].copy_from_slice(&code.to_le_bytes()),
            InvalidValue => out[0] = 7,
            UnknownName => out[0] = 9,
        }
        out[64] = if matches!(self, Status(_)) { 7 } else { 8 };
    }
}

/// Project the four UTF-8 pseudo-header arms of 0x17985c0.
/// The caller supplies the opaque 32-byte descriptor for the value. Its
/// first word must be nonzero, as for a live native input. No pointers
/// are dereferenced. Returns None for names handled by other branches,
/// Some(false) for the error path and Some(true) for a transferred value.
pub fn write_text_header(
    name: &[u8],
    value: &[u8],
    descriptor: &[u8; 32],
    out: &mut [u8; 65],
) -> Option<bool> {
    let tag = match name {
        b":authority" => 2,
        b":scheme" => 4,
        b":path" => 5,
        b":protocol" => 6,
        _ => return None,
    };
    if core::str::from_utf8(value).is_err() || descriptor[..8] == [0; 8] {
        SevenByteHeader::InvalidValue.write_fields(out);
        return Some(false);
    }
    out[..32].copy_from_slice(descriptor);
    out[64] = tag;
    Some(true)
}

/// Logical result of the :method value parser at 0x2e4fe40.
/// Extension slices borrow the original spelling. The target copies them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodValue<'a> {
    Standard(u8),
    Inline(&'a [u8]),
    Allocated(&'a [u8]),
    Invalid,
}

impl MethodValue<'_> {
    /// Inner discriminant. The caller maps 11 to header error (7, 8)
    /// and accepts the other cases with outer tag 3.
    pub fn tag(self) -> u8 {
        match self {
            Self::Standard(code) => code,
            Self::Inline(_) => 9,
            Self::Allocated(_) => 10,
            Self::Invalid => 11,
        }
    }
}

/// Classify a :method value assuming allocation succeeds on the long path.
pub fn method_value(value: &[u8]) -> MethodValue<'_> {
    use MethodValue::*;
    match value {
        b"OPTIONS" => Standard(0),
        b"GET" => Standard(1),
        b"POST" => Standard(2),
        b"PUT" => Standard(3),
        b"DELETE" => Standard(4),
        b"HEAD" => Standard(5),
        b"TRACE" => Standard(6),
        b"CONNECT" => Standard(7),
        b"PATCH" => Standard(8),
        [] => Invalid,
        other => {
            if !other
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
            {
                Invalid
            } else if other.len() < 15 {
                Inline(other)
            } else {
                Allocated(other)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_three_digit_ascii;

    #[test]
    fn separates_name_value_and_status_writes() {
        use super::{SevenByteHeader::*, seven_byte_header};
        for (name, value, expected, low, high, tag) in [
            (b":status", &b"100"[..], Status(100), 100, 0, 7),
            (b":status", b"999", Status(999), 231, 3, 7),
            (b":status", b"099", InvalidValue, 7, 0xaa, 8),
            (b":status", b"200 ", InvalidValue, 7, 0xaa, 8),
            (b":Status", b"200", UnknownName, 9, 0xaa, 8),
            (b":scheme", b"200", Scheme, 0xaa, 0xaa, 0xaa),
            (b":method", b"200", Method, 0xaa, 0xaa, 0xaa),
        ] {
            let result = seven_byte_header(name, value).unwrap();
            assert_eq!(result, expected);
            let mut out = [0xaa; 65];
            result.write_fields(&mut out);
            assert_eq!((out[0], out[1], out[64]), (low, high, tag));
            assert_eq!(out[2..64], [0xaa; 62]);
        }
        for name in [&b"status!"[..], b":statu", b":status!"] {
            assert_eq!(seven_byte_header(name, b"200"), None);
        }
    }

    #[test]
    fn method_value_accepts_the_full_token_alphabet() {
        use super::{MethodValue, method_value};
        // RFC 9110 tchar: "!" / "#" / "$" / "%" / "&" / "'" / "*"
        // / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA.
        for value in [&b"A#B"[..], b"A$B", b"A%B", b"A&B", b"A'B"] {
            assert_eq!(method_value(value), MethodValue::Inline(value));
        }
        let long = b"ABCDEFGHIJKLM#O";
        assert_eq!(method_value(long), MethodValue::Allocated(long));
        for value in [&b"A B"[..], b"A(B", b"A\"B"] {
            assert_eq!(method_value(value), MethodValue::Invalid);
        }
    }

    #[test]
    fn accepts_every_three_digit_decimal_value() {
        for value in 100u32..=999u32 {
            let bytes = [
                b'0' + (value / 100) as u8,
                b'0' + ((value / 10) % 10) as u8,
                b'0' + (value % 10) as u8,
            ];
            assert_eq!(parse_three_digit_ascii(&bytes), value);
        }
    }

    #[test]
    fn rejects_non_three_byte_lengths() {
        for length in [0, 1, 2, 4, 32] {
            let input = [b'7'; 32];
            assert_eq!(parse_three_digit_ascii(&input[..length]), 0);
        }
    }

    #[test]
    fn matches_the_instruction_derived_relation_for_every_byte_triple() {
        for first in u8::MIN..=u8::MAX {
            for second in u8::MIN..=u8::MAX {
                for third in u8::MIN..=u8::MAX {
                    let expected = if (b'1'..=b'9').contains(&first)
                        && second.is_ascii_digit()
                        && third.is_ascii_digit()
                    {
                        u32::from(first - b'0') * 100
                            + u32::from(second - b'0') * 10
                            + u32::from(third - b'0')
                    } else {
                        0
                    };
                    assert_eq!(parse_three_digit_ascii(&[first, second, third]), expected);
                }
            }
        }
    }
}

/// Transfer the :method result through the caller at 0x1798827.
/// Scratch models the helper's preexisting stack bytes, including padding
/// copied to the result. The allocation address is an opaque token supplied
/// for a successful long allocation. No memory at that address is accessed.
/// Returns false for a rejected value. Cleanup is outside this projection.
pub fn write_method_header(
    value: &[u8],
    mut scratch: [u8; 24],
    allocation: core::num::NonZeroU64,
    out: &mut [u8; 65],
) -> bool {
    let method = method_value(value);
    scratch[0] = method.tag();
    match method {
        MethodValue::Invalid => {
            SevenByteHeader::InvalidValue.write_fields(out);
            return false;
        }
        MethodValue::Standard(_) => {}
        MethodValue::Inline(bytes) => {
            scratch[1..16].fill(0);
            scratch[1..=bytes.len()].copy_from_slice(bytes);
            scratch[16] = bytes.len() as u8;
        }
        MethodValue::Allocated(bytes) => {
            scratch[8..16].copy_from_slice(&allocation.get().to_le_bytes());
            scratch[16..24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        }
    }
    out[..24].copy_from_slice(&scratch);
    out[64] = 3;
    true
}

/// Observed disposition of the input value on normal return.
/// The release labels identify calls through slot +0x20, without invoking them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueDisposition {
    ReleaseInCaller,
    ReleaseInTextHelper,
    Transferred,
}

/// Project the empty-name and colon-prefixed branches at 0x17985c0.
/// A nonempty ordinary name returns None without touching the output.
/// As in write_text_header, the descriptor must denote the supplied value
/// and have a nonzero first word. Method scratch and allocation are as in
/// write_method_header. Only the output tag and defined stores are modeled.
pub fn write_pseudo_header(
    name: &[u8],
    value: &[u8],
    descriptor: &[u8; 32],
    scratch: [u8; 24],
    allocation: core::num::NonZeroU64,
    out: &mut [u8; 65],
) -> Option<ValueDisposition> {
    use ValueDisposition::*;
    match name.first() {
        None => {
            out[0] = 0;
            out[64] = 8;
        }
        Some(b':') => {
            if let Some(ok) = write_text_header(name, value, descriptor, out) {
                return Some(if ok { Transferred } else { ReleaseInTextHelper });
            }
            match seven_byte_header(name, value) {
                Some(SevenByteHeader::Method) => {
                    write_method_header(value, scratch, allocation, out);
                }
                other => other
                    .unwrap_or(SevenByteHeader::UnknownName)
                    .write_fields(out),
            }
        }
        Some(_) => return None,
    }
    Some(ReleaseInCaller)
}

/// Normal return after ordinary name parsing. The input value is released
/// by the caller in all cases. No callbacks or allocations are executed.
#[derive(Debug, PartialEq, Eq)]
pub enum OrdinaryResult<'a> {
    Rejected {
        release_parsed_name: bool,
    },
    /// Bytes copied to the new allocation, empty for the static descriptor.
    Accepted(&'a [u8]),
}

/// Project 0x1798696 onward. Supply None for name-helper error or the
/// 32 bytes at helper output +8 (including any opaque scratch) on success.
/// The allocation token models successful copying for a nonempty value.
/// Descriptor tables use linked VAs with zero load bias.
pub fn write_ordinary_header<'a>(
    parsed_name: Option<&[u8; 32]>,
    value: &'a [u8],
    allocation: core::num::NonZeroU64,
    out: &mut [u8; 65],
) -> OrdinaryResult<'a> {
    let reject = |out: &mut [u8; 65], release_parsed_name| {
        out[0] = 7;
        out[64] = 8;
        OrdinaryResult::Rejected {
            release_parsed_name,
        }
    };
    let Some(name) = parsed_name else {
        return reject(out, false);
    };
    if value
        .iter()
        .any(|&byte| matches!(byte, 0..=8 | 10..=31 | 127))
    {
        return reject(out, name[..8] != [0; 8]);
    }
    let (table, data, owner): (u64, u64, u64) = if value.is_empty() {
        (0x6403fc0, 1, 0)
    } else {
        let ptr = allocation.get();
        let table = CopyTable::for_allocation(ptr).address();
        (table, ptr, ptr | 1)
    };
    out[..32].copy_from_slice(name);
    out[32..40].copy_from_slice(&table.to_le_bytes());
    out[40..48].copy_from_slice(&data.to_le_bytes());
    out[48..56].copy_from_slice(&(value.len() as u64).to_le_bytes());
    out[56..64].copy_from_slice(&owner.to_le_bytes());
    out[64] = 0;
    OrdinaryResult::Accepted(value)
}

/// Exact byte lookup at 0x2e51860. None denotes the 0x51 fallback,
/// which still requires the caller's custom-name admission check.
pub fn standard_name_id(name: &[u8]) -> Option<u8> {
    Some(match name {
        b"accept" => 0,
        b"accept-charset" => 1,
        b"accept-encoding" => 2,
        b"accept-language" => 3,
        b"accept-ranges" => 4,
        b"access-control-allow-credentials" => 5,
        b"access-control-allow-headers" => 6,
        b"access-control-allow-methods" => 7,
        b"access-control-allow-origin" => 8,
        b"access-control-expose-headers" => 9,
        b"access-control-max-age" => 10,
        b"access-control-request-headers" => 11,
        b"access-control-request-method" => 12,
        b"age" => 13,
        b"allow" => 14,
        b"alt-svc" => 15,
        b"authorization" => 16,
        b"cache-control" => 17,
        b"cache-status" => 18,
        b"cdn-cache-control" => 19,
        b"connection" => 20,
        b"content-disposition" => 21,
        b"content-encoding" => 22,
        b"content-language" => 23,
        b"content-length" => 24,
        b"content-location" => 25,
        b"content-range" => 26,
        b"content-security-policy" => 27,
        b"content-security-policy-report-only" => 28,
        b"content-type" => 29,
        b"cookie" => 30,
        b"dnt" => 31,
        b"date" => 32,
        b"etag" => 33,
        b"expect" => 34,
        b"expires" => 35,
        b"forwarded" => 36,
        b"from" => 37,
        b"host" => 38,
        b"if-match" => 39,
        b"if-modified-since" => 40,
        b"if-none-match" => 41,
        b"if-range" => 42,
        b"if-unmodified-since" => 43,
        b"last-modified" => 44,
        b"link" => 45,
        b"location" => 46,
        b"max-forwards" => 47,
        b"origin" => 48,
        b"pragma" => 49,
        b"proxy-authenticate" => 50,
        b"proxy-authorization" => 51,
        b"public-key-pins" => 52,
        b"public-key-pins-report-only" => 53,
        b"range" => 54,
        b"referer" => 55,
        b"referrer-policy" => 56,
        b"refresh" => 57,
        b"retry-after" => 58,
        b"sec-websocket-accept" => 59,
        b"sec-websocket-extensions" => 60,
        b"sec-websocket-key" => 61,
        b"sec-websocket-protocol" => 62,
        b"sec-websocket-version" => 63,
        b"server" => 64,
        b"set-cookie" => 65,
        b"strict-transport-security" => 66,
        b"te" => 67,
        b"trailer" => 68,
        b"transfer-encoding" => 69,
        b"user-agent" => 70,
        b"upgrade" => 71,
        b"upgrade-insecure-requests" => 72,
        b"vary" => 73,
        b"via" => 74,
        b"warning" => 75,
        b"www-authenticate" => 76,
        b"x-content-type-options" => 77,
        b"x-dns-prefetch-control" => 78,
        b"x-frame-options" => 79,
        b"x-xss-protection" => 80,
        _ => return None,
    })
}

/// Ordinary branch at 0x179868b including the name helper at 0x2e51760.
/// Tokens stand for successful allocations. The returned optional slice
/// describes the name copy, even if value rejection then releases it.
/// Standard names retain the supplied scratch bytes beyond their ID.
pub fn write_named_header<'n, 'v>(
    name: &'n [u8],
    value: &'v [u8],
    name_allocation: core::num::NonZeroU64,
    value_allocation: core::num::NonZeroU64,
    mut scratch: [u8; 32],
    out: &mut [u8; 65],
) -> (Option<&'n [u8]>, OrdinaryResult<'v>) {
    // The table at 0x619730 preserves allowed bytes and zeros all others.
    // No standard spelling contains zero, so admission can precede lookup.
    // This includes double quote (0x22), as stored at 0x619752.
    let allowed = |b: &u8| {
        matches!(*b, b'a'..=b'z' | b'0'..=b'9' | b'!'..=b'\'' |
            b'*' | b'+' | b'-' | b'.' | b'^'..=b'`' | b'|' | b'~')
    };
    if !(1..=65535).contains(&name.len()) || !name.iter().all(allowed) {
        return (
            None,
            write_ordinary_header(None, value, value_allocation, out),
        );
    }
    let copied = if let Some(id) = standard_name_id(name) {
        scratch[..8].fill(0);
        scratch[8] = id;
        None
    } else {
        let ptr = name_allocation.get();
        let table = CopyTable::for_allocation(ptr).address();
        scratch[..8].copy_from_slice(&table.to_le_bytes());
        scratch[8..16].copy_from_slice(&ptr.to_le_bytes());
        scratch[16..24].copy_from_slice(&(name.len() as u64).to_le_bytes());
        scratch[24..].copy_from_slice(&(ptr | 1).to_le_bytes());
        Some(name)
    };
    (
        copied,
        write_ordinary_header(Some(&scratch), value, value_allocation, out),
    )
}

/// Descriptor tables selected by the custom name and nonempty value copies.
/// Addresses are linked VAs. Data and owner words are opaque address tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyTable {
    Even,
    Odd,
}

/// Normal calls to 0x635de30 have a zero third argument. Pairs are
/// (address, size), in call order. Failure variants stop at the error edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyRelease {
    Direct(u64, u64),
    Retained,
    Last {
        payload: (u64, u64),
        control: (u64, u64),
    },
    LengthCarry,
    NegativeSize,
}

/// Snapshot at an even owner token, before the locked decrement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedCopy {
    pub data: u64,
    pub capacity: u64,
    pub references: u64,
}

impl CopyTable {
    fn for_allocation(ptr: u64) -> Self {
        if ptr & 1 == 0 { Self::Even } else { Self::Odd }
    }

    pub fn address(self) -> u64 {
        match self {
            Self::Even => 0x64040e8,
            Self::Odd => 0x64040c0,
        }
    }

    /// Slot +32 at 0x161c4c0 / 0x161c3f0. Supply the corresponding
    /// snapshot for an even owner, otherwise it is ignored. None means
    /// missing shared state. Projects one transition without racing writers.
    pub fn release(
        self,
        owner: u64,
        data: u64,
        length: u64,
        shared: Option<&mut SharedCopy>,
    ) -> Option<CopyRelease> {
        use CopyRelease::*;
        if owner & 1 == 0 {
            let state = shared?;
            state.references = state.references.wrapping_sub(1);
            return Some(if state.references != 0 {
                Retained
            } else if state.capacity > i64::MAX as u64 {
                NegativeSize
            } else {
                Last {
                    payload: (state.data, state.capacity),
                    control: (owner, 24),
                }
            });
        }
        let base = match self {
            Self::Even => owner & !1,
            Self::Odd => owner,
        };
        Some(match data.wrapping_sub(base).checked_add(length) {
            None => LengthCarry,
            Some(size) if size > i64::MAX as u64 => NegativeSize,
            Some(size) => Direct(base, size),
        })
    }
}

impl OrdinaryResult<'_> {
    /// Follow the call at 0x1798731 using the copy and name allocation
    /// from the same write_named_header invocation. A fresh copy is unshared.
    pub fn rejected_name_release(
        &self,
        copied: Option<&[u8]>,
        allocation: core::num::NonZeroU64,
    ) -> Option<CopyRelease> {
        if !matches!(
            self,
            Self::Rejected {
                release_parsed_name: true
            }
        ) {
            return None;
        }
        let ptr = allocation.get();
        CopyTable::for_allocation(ptr).release(ptr | 1, ptr, copied?.len() as u64, None)
    }
}

/// Prefix widths used by the literal and string readers at 0x177bb00
/// and 0x177be90.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderPrefix {
    Four,
    Six,
    Seven,
}

/// Decode the integer at 0x177b320. Consumed bytes stay consumed on
/// error, including the fifth byte if it still requests continuation.
pub fn header_integer(input: &[u8], cursor: &mut usize, prefix: HeaderPrefix) -> Result<u64, u8> {
    let mut next = || {
        let byte = *input.get(*cursor).ok_or(1u8)?;
        *cursor += 1;
        Ok::<_, u8>(byte)
    };
    let mask = match prefix {
        HeaderPrefix::Four => 15,
        HeaderPrefix::Six => 63,
        HeaderPrefix::Seven => 127,
    };
    let mut value = u64::from(next()? & mask);
    if value == u64::from(mask) {
        for shift in [0, 7, 14, 21] {
            let byte = next()?;
            value += u64::from(byte & 127) << shift;
            if byte < 128 {
                return Ok(value);
            }
        }
        return Err(11);
    }
    Ok(value)
}

/// The literal reader either identifies both raw slices for 0x17985c0,
/// requests a table lookup, or needs the encoded-string helper.
/// At the encoded boundary the cursor points to the payload.
#[derive(Debug, Eq, PartialEq)]
pub enum LiteralInput<'a> {
    Raw {
        name: &'a [u8],
        value: &'a [u8],
    },
    Indexed(u64),
    Encoded {
        name: Option<&'a [u8]>,
        length: usize,
    },
}

fn string_prefix(input: &[u8], cursor: &mut usize) -> Result<(usize, bool), u8> {
    let first = *input.get(*cursor).ok_or(0u8)?;
    let length = header_integer(input, cursor, HeaderPrefix::Seven)? as usize;
    if length > input.len() - *cursor {
        return Err(2);
    }
    Ok((length, first & 128 != 0))
}

/// Follow 0x177bb00 through the two unencoded string reads. Errors
/// carry the byte stored at output +0 with tag 8 at +64. This projects
/// the scan offset before the rewind at 0x177bd51 and descriptor construction.
pub fn literal_input<'a>(
    input: &'a [u8],
    cursor: &mut usize,
    incremental: bool,
) -> Result<LiteralInput<'a>, u8> {
    use HeaderPrefix::*;
    let index = header_integer(input, cursor, if incremental { Six } else { Four })?;
    if index != 0 {
        return Ok(LiteralInput::Indexed(index));
    }
    let mut name = None;
    loop {
        let (length, encoded) = string_prefix(input, cursor)?;
        if encoded {
            return Ok(LiteralInput::Encoded { name, length });
        }
        let bytes = &input[*cursor..*cursor + length];
        *cursor += length;
        if let Some(name) = name {
            return Ok(LiteralInput::Raw { name, value: bytes });
        }
        name = Some(bytes);
    }
}

/// Logical #115 mutable byte buffer and cursor. Addresses are opaque words.
/// For a shared owner, references models the count at owner + 32.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiteralBuffer {
    pub data: u64,
    pub length: u64,
    pub capacity: u64,
    pub owner: u64,
    pub references: u64,
    pub cursor: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RawSplit {
    /// Frozen descriptor in target word order.
    pub descriptor: [u64; 4],
    /// Initial contents of a newly allocated 40-byte control block.
    pub promotion: Option<[u64; 5]>,
}

impl LiteralBuffer {
    /// Normal raw arm of 0x177b440 through 0x177b625. Supply a fresh
    /// aligned control address for an inline owner. None excludes invalid
    /// inputs and failure edges without simulating their partial writes.
    pub fn split_raw(&mut self, prefix: u64, payload: u64, control: u64) -> Option<RawSplit> {
        let skip = self.cursor.checked_add(prefix)?;
        let cut = skip.checked_add(payload)?;
        if cut > self.length || self.length > self.capacity {
            return None;
        }
        let promotion = if self.owner & 1 != 0 {
            if control == 0 || control & 7 != 0 {
                return None;
            }
            let offset = self.owner >> 5;
            let block = [
                self.capacity.checked_add(offset)?,
                self.data.wrapping_sub(offset),
                self.length.checked_add(offset)?,
                (self.owner >> 2) & 7,
                2,
            ];
            self.owner = control;
            self.references = 2;
            Some(block)
        } else {
            if self.owner == 0 || !(1..i64::MAX as u64).contains(&self.references) {
                return None;
            }
            self.references += 1;
            None
        };
        let descriptor = [0x6404170, self.data.wrapping_add(skip), payload, self.owner];
        self.data = self.data.wrapping_add(cut);
        self.length -= cut;
        self.capacity -= cut;
        self.cursor = 0;
        Some(RawSplit {
            descriptor,
            promotion,
        })
    }
}

impl LiteralBuffer {
    /// Project the two materializations leading to 0x177bde5. Input spans
    /// the entire current buffer, including any bytes before the cursor.
    /// Only commit on a complete raw pair. For scan errors or other routes
    /// use literal_input directly to inspect the intermediate scan state.
    pub fn raw_pair(
        &mut self,
        input: &[u8],
        incremental: bool,
        control: u64,
    ) -> Option<[RawSplit; 2]> {
        if input.len() as u64 != self.length {
            return None;
        }
        let mut scan = usize::try_from(self.cursor).ok()?;
        let LiteralInput::Raw { name, value } =
            literal_input(input, &mut scan, incremental).ok()?
        else {
            return None;
        };
        // A zero name index occupies one byte for either prefix width.
        // Slice positions retain the actual lengths of nonminimal encodings.
        let mut buffer = *self;
        buffer.cursor += 1;
        let name_start = name.as_ptr() as usize - input.as_ptr() as usize;
        let name_end = name_start + name.len();
        let value_start = scan - value.len();
        let first = buffer.split_raw(
            name_start as u64 - buffer.cursor,
            name.len() as u64,
            control,
        )?;
        let second =
            buffer.split_raw((value_start - name_end) as u64, value.len() as u64, control)?;
        *self = buffer;
        Some([first, second])
    }
}

/// Meaningful fields selected at 0x177b6c0. Dynamic addresses identify
/// the source of the tail call to 0x177e900, before any ownership changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderLookup {
    Authority,
    Method(u8),
    Path(&'static [u8]),
    Scheme(&'static [u8]),
    Status(u16),
    Ordinary { id: u8, value: &'static [u8] },
    Dynamic(u64),
}

/// Four words starting at the literal reader's context + 16.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeaderRing {
    pub capacity: u64,
    pub base: u64,
    pub head: u64,
    pub length: u64,
}

impl HeaderRing {
    /// One-based index. Zero is a separate literal route in the caller.
    /// Ring arithmetic models the machine words without dereferencing them.
    pub fn lookup(self, index: u64) -> Result<HeaderLookup, u8> {
        use HeaderLookup::*;
        const STATUS: [u16; 7] = [200, 204, 206, 304, 400, 404, 500];
        const IDS: [u8; 47] = [
            1, 2, 3, 4, 0, 8, 13, 14, 16, 17, 21, 22, 23, 24, 25, 26, 29, 30, 32, 33, 34, 35,
            37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 50, 51, 54, 55, 57, 58, 64, 65, 66, 69,
            70, 73, 74, 76,
        ];
        Ok(match index {
            0 => return Err(5),
            1 => Authority,
            2 | 3 => Method((index - 1) as u8),
            4 => Path(b"/"),
            5 => Path(b"/index.html"),
            6 => Scheme(b"http"),
            7 => Scheme(b"https"),
            8..=14 => Status(STATUS[(index - 8) as usize]),
            15..=61 => Ordinary {
                id: IDS[(index - 15) as usize],
                value: if index == 16 { b"gzip, deflate" } else { b"" },
            },
            _ => {
                let relative = index - 62;
                if relative >= self.length {
                    return Err(5);
                }
                let mut slot = self.head.wrapping_add(relative);
                if slot >= self.capacity {
                    slot -= self.capacity;
                }
                Dynamic(self.base.wrapping_add(slot.wrapping_mul(72)))
            }
        })
    }
}

/// Indexed-name path of 0x177bb00. Error denotes output tag 8.
/// Dynamic and encoded cases stop before cloning or decoding respectively.
#[derive(Debug, Eq, PartialEq)]
pub enum IndexedValue {
    Error(u8),
    CloneAt(u64),
    Encoded {
        header: HeaderLookup,
        length: usize,
    },
    Dispatch {
        header: HeaderLookup,
        selector: u8,
        value: RawSplit,
    },
}

impl LiteralBuffer {
    /// Project up to the call at 0x177bd0b. A scan error retains its
    /// consumed prefix. None excludes zero index, inconsistent buffer
    /// inputs and unsupported split failures without committing changes.
    pub fn indexed_value(
        &mut self,
        input: &[u8],
        incremental: bool,
        ring: HeaderRing,
        control: u64,
    ) -> Option<IndexedValue> {
        use HeaderLookup::*;
        use IndexedValue::*;
        if input.len() as u64 != self.length || self.cursor > self.length {
            return None;
        }
        let mut scan = self.cursor as usize;
        let prefix = if incremental { HeaderPrefix::Six } else { HeaderPrefix::Four };
        let mut read = || {
            let index = header_integer(input, &mut scan, prefix)?;
            if index == 0 {
                return Ok(None);
            }
            let header = ring.lookup(index)?;
            let selector = match header {
                Dynamic(address) => return Ok(Some(CloneAt(address))),
                Ordinary { .. } => 0,
                Authority => 1,
                Method(_) => 2,
                Scheme(_) => 3,
                Path(_) => 4,
                Status(_) => 6,
            };
            let saved = scan;
            let (length, encoded) = string_prefix(input, &mut scan)?;
            if encoded {
                return Ok(Some(Encoded { header, length }));
            }
            let mut buffer = *self;
            buffer.cursor = saved as u64;
            let Some(value) = buffer.split_raw((scan - saved) as u64, length as u64, control) else {
                return Ok(None);
            };
            *self = buffer;
            Ok(Some(Dispatch { header, selector, value }))
        };
        let result = read().unwrap_or_else(|code| Some(Error(code)));
        if matches!(result, Some(Error(_) | CloneAt(_) | Encoded { .. })) {
            self.cursor = scan as u64;
        }
        result
    }
}

impl LiteralBuffer {
    // Stage the split so callers can decline other dispatch arms. Both
    // ordinary exits release the frozen input at 0x17981f6. The live tail
    // keeps the owner alive, including when the remaining length is zero.
    fn indexed_copy_input<'a>(
        mut self,
        input: &'a [u8],
        incremental: bool,
        ring: HeaderRing,
        control: u64,
    ) -> Option<(Self, HeaderLookup, &'a [u8])> {
        let IndexedValue::Dispatch { header, value, .. } =
            self.indexed_value(input, incremental, ring, control)?
        else {
            return None;
        };
        let end = input.len() - self.length as usize;
        let start = end - value.descriptor[2] as usize;
        self.references -= 1;
        Some((self, header, &input[start..end]))
    }

    /// Static ordinary indexed names at 0x1797e41, normal returns only.
    /// On success bytes 9..32 of the name are unspecified scratch, modeled
    /// by retaining those output bytes. The allocation token represents a
    /// successful nonempty copy. Other routes leave both arguments intact.
    pub fn write_indexed_ordinary<'a>(
        &mut self,
        input: &'a [u8],
        incremental: bool,
        ring: HeaderRing,
        control: u64,
        allocation: core::num::NonZeroU64,
        out: &mut [u8; 65],
    ) -> Option<OrdinaryResult<'a>> {
        let (tail, HeaderLookup::Ordinary { id, .. }, value) =
            self.indexed_copy_input(input, incremental, ring, control)?
        else {
            return None;
        };
        let mut name = [0; 32];
        name[8] = id;
        name[9..].copy_from_slice(&out[9..32]);
        *self = tail;
        Some(write_ordinary_header(Some(&name), value, allocation, out))
    }
}

impl LiteralBuffer {
    /// Replace a static indexed status at 0x1798020. A malformed value
    /// consumes its split and writes error 8, unlike literal :status (7).
    /// None excludes other routes and leaves the buffer and output intact.
    pub fn write_indexed_status(
        &mut self,
        input: &[u8],
        incremental: bool,
        ring: HeaderRing,
        control: u64,
        out: &mut [u8; 65],
    ) -> Option<Result<u16, u8>> {
        let (tail, HeaderLookup::Status(_), value) =
            self.indexed_copy_input(input, incremental, ring, control)?
        else {
            return None;
        };
        *self = tail;
        let status = parse_three_digit_ascii(value) as u16;
        if status == 0 {
            out[0] = 8;
            out[64] = 8;
            Some(Err(8))
        } else {
            SevenByteHeader::Status(status).write_fields(out);
            Some(Ok(status))
        }
    }
}
