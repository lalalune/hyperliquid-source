//! Binary-grounded `#115` MessagePack decoder for `ExchangeMisc` (`0x31050e0`, `11,761 B`).
//!
//! Reconstructs the 12-field `ExchangeMisc` deserialization semantics verified against
//! Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
//!
//! | Index | Field | Type | Default when omitted |
//! |---:|---|---|---|
//! | 0 | `uta` | `BTreeMap<Address, (u64, AccountType)>` | required |
//! | 1 | `mou` | `OracleUpdates` | required |
//! | 2 | `sgd` | `Option<DurationSeconds>` | `None` |
//! | 3 | `sog` | `BucketGuard` | `BucketGuard { last_bucket: 10_512_000, bucket_millis: 3_000 }` |
//! | 4 | `tde` | `bool` | `false` |
//! | 5 | `tce` | `bool` | `true` |
//! | 6 | `i` | `Option<(u64, bool)>` | `None` |
//! | 7 | `mtpt` | `u64` (`usize` on x86-64) | `1_000` |
//! | 8 | `pmc` | `NaiveDateTime115` | `1970-01-01T00:00:00` (`0x00f6_401a`, `0`, `0`) |
//! | 9 | `sre` | `BTreeSet<Address>` | empty |
//! | 10 | `vpv` | `BTreeMap<Address, PublisherVisorVersionReport>` | empty |
//! | 11 | `aci` | `NonZeroU64` | `1_000` |

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU64;

/// 20-byte Ethereum-style address used for `User`, `CValidator`, and visor commit hashes.
pub type Address = [u8; 20];

/// Default `rmp_serde` container recursion depth limit in node `#115`.
pub const DEFAULT_MAX_DEPTH: u16 = 1024;
/// Default `sog.bucket_millis` (`0xbb8`).
pub const DEFAULT_SOG_BUCKET_MILLIS: u64 = 3_000;
/// Default `sog.last_bucket` (`1971-01-01T00:00:00` ms `31_536_000_000 / 3_000`).
pub const DEFAULT_SOG_LAST_BUCKET: u64 = 10_512_000;
/// Default `mtpt` (`0x3e8`).
pub const DEFAULT_MTPT: u64 = 1_000;
/// Default `aci` (`0x3e8`).
pub const DEFAULT_ACI: u64 = 1_000;

/// Account classification stored in `ExchangeMisc::uta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AccountType {
    Technical = 0,
    Treasury = 1,
}

/// Oracle source discriminator stored in `OracleUpdates::source` (`l`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OracleSource {
    Oracle = 0,
    ReferenceOracle = 1,
}

/// Non-zero raw oracle price (`PxPriv`) stored in `OracleUpdates::updates`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OraclePx(pub NonZeroU64);

impl OraclePx {
    #[must_use]
    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0.get()
    }
}

/// Decoded `mou` (`OracleUpdates`): 3-bucket `OracleKindMap<Vec<(u64, OraclePx)>>` and source tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleUpdates {
    pub updates: [Vec<(u64, OraclePx)>; 3],
    pub source: OracleSource,
}

/// Non-negative finite floating-point duration in seconds (`Duration(f64)`).
///
/// Preserves the exact IEEE-754 bit pattern (including `-0.0` -> `0x8000_0000_0000_0000`),
/// matching `#115` `0x46f3cb0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DurationSeconds(f64);

impl DurationSeconds {
    #[must_use]
    pub fn new(value: f64) -> Option<Self> {
        if value.is_finite() && value >= 0.0 {
            Some(Self(value))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }

    #[must_use]
    pub const fn to_bits(self) -> u64 {
        self.0.to_bits()
    }
}

/// Decoded `sog` (`BucketGuard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: NonZeroU64,
}

impl Default for BucketGuard {
    fn default() -> Self {
        Self {
            last_bucket: DEFAULT_SOG_LAST_BUCKET,
            bucket_millis: NonZeroU64::new(DEFAULT_SOG_BUCKET_MILLIS).expect("3000 is non-zero"),
        }
    }
}

/// Packed `chrono::NaiveDateTime` layout used by node `#115` `Time` (`pmc` and `vpv[].time`).
///
/// `packed_date` matches `chrono::NaiveDate`'s `yof` representation:
/// `((year as u32) << 13) | (ordinal << 4) | year_flags`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NaiveDateTime115 {
    pub packed_date: u32,
    pub secs: u32,
    pub nanos: u32,
}

impl NaiveDateTime115 {
    /// Default `1970-01-01T00:00:00`.
    pub const EPOCH: Self = Self {
        packed_date: 0x00f6_401a,
        secs: 0,
        nanos: 0,
    };

    /// Parse an ISO-8601 naive datetime string matching `#115`
    /// `0x472e750 -> 0x1620be0` (`chrono::format::parse_and_remainder`, 18-item table
    /// `0x6405668..0x6405818`) and `0x1627e60` (`Parsed::to_naive_datetime_with_offset`).
    pub fn parse_iso(s: &str) -> Result<Self, &'static str> {
        let mut rest = s;

        // Item 0: Numeric::Year (leading Unicode whitespace, optional +/- sign,
        // 1..=4 digits if unsigned or 1+ digits if signed).
        let (year, next) = parse_chrono_year(rest)?;
        rest = next;

        // Items 1..=2: Space + Literal("-")
        rest = expect_ws_literal(rest, '-')?;

        // Item 3: Numeric::Month (leading Unicode whitespace, 1..=2 digits, immediate 1..=12 check)
        let (month, next) = parse_chrono_u32_2(rest, 1, 12)?;
        rest = next;

        // Items 4..=5: Space + Literal("-")
        rest = expect_ws_literal(rest, '-')?;

        // Item 6: Numeric::Day (leading Unicode whitespace, 1..=2 digits, immediate 1..=31 check)
        let (day, next) = parse_chrono_u32_2(rest, 1, 31)?;
        rest = next;

        // Items 7..=8: Space + Literal("T")
        rest = expect_ws_literal(rest, 'T')?;

        // Item 9: Numeric::Hour (leading Unicode whitespace, 1..=2 digits, immediate 0..=23 check)
        let (hour, next) = parse_chrono_u32_2(rest, 0, 23)?;
        rest = next;

        // Items 10..=11: Space + Literal(":")
        rest = expect_ws_literal(rest, ':')?;

        // Item 12: Numeric::Minute (leading Unicode whitespace, 1..=2 digits, immediate 0..=59 check)
        let (minute, next) = parse_chrono_u32_2(rest, 0, 59)?;
        rest = next;

        // Items 13..=14: Space + Literal(":")
        rest = expect_ws_literal(rest, ':')?;

        // Item 15: Numeric::Second (leading Unicode whitespace, 1..=2 digits, immediate 0..=60 check)
        let (second, next) = parse_chrono_u32_2(rest, 0, 60)?;
        rest = next;

        // Item 16: Fixed::Nanosecond (optional "." + 1+ ASCII digits; no whitespace around ".")
        let frac_nanos = if let Some(after_dot) = rest.strip_prefix('.') {
            let b = after_dot.as_bytes();
            if b.is_empty() {
                return Err("premature end of input");
            }
            if !b[0].is_ascii_digit() {
                return Err("input contains invalid characters");
            }
            let mut pos = 0usize;
            let mut nanos: u32 = 0;
            let mut scale: u32 = 100_000_000;
            while pos < b.len() && b[pos].is_ascii_digit() {
                let d = u32::from(b[pos] - b'0');
                if scale > 0 {
                    nanos += d * scale;
                    scale /= 10;
                }
                pos += 1;
            }
            rest = &after_dot[pos..];
            nanos
        } else {
            0
        };

        // Item 17: trailing Space (Unicode char::is_whitespace)
        rest = rest.trim_start();
        if !rest.is_empty() {
            return Err("trailing input");
        }

        // Phase 2 (`0x1627e60` Parsed::to_naive_datetime_with_offset): year & calendar day bounds
        if !(-262_143..=262_142).contains(&year) {
            return Err("input is out of range");
        }
        let leap = is_leap_year(year);
        let max_day = days_in_month(month, leap);
        if day > max_day {
            return Err("input is out of range");
        }

        let ordinal = day_of_year(month, day, leap);
        let flags = year_flags(year, leap);
        let packed_date = ((year as u32) << 13) | (ordinal << 4) | u32::from(flags);
        let (secs, nanos) = if second == 60 {
            (hour * 3600 + minute * 60 + 59, 1_000_000_000 + frac_nanos)
        } else {
            (hour * 3600 + minute * 60 + second, frac_nanos)
        };

        Ok(Self {
            packed_date,
            secs,
            nanos,
        })
    }
}

impl Default for NaiveDateTime115 {
    fn default() -> Self {
        Self::EPOCH
    }
}

/// Decoded `vpv` entry (`PublisherVisorVersionReport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublisherVisorVersionReport {
    pub version: Option<Address>,
    pub time: NaiveDateTime115,
}

/// Decoded 12-field `ExchangeMisc` matching node `#115` `0x31050e0`.
#[derive(Debug, Clone, PartialEq)]
pub struct ExchangeMisc {
    pub uta: BTreeMap<Address, (u64, AccountType)>,
    pub mou: OracleUpdates,
    pub sgd: Option<DurationSeconds>,
    pub sog: BucketGuard,
    pub tde: bool,
    pub tce: bool,
    pub i: Option<(u64, bool)>,
    pub mtpt: u64,
    pub pmc: NaiveDateTime115,
    pub sre: BTreeSet<Address>,
    pub vpv: BTreeMap<Address, PublisherVisorVersionReport>,
    pub aci: NonZeroU64,
}

/// Error returned by `#115` `0x31050e0`, mirroring `rmp_serde::decode::Error` discriminants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeMiscDecodeError {
    /// Tag `0`: unexpected EOF while reading a MessagePack marker byte.
    InvalidMarkerRead,
    /// Tag `1`: unexpected EOF while reading a MessagePack payload or length.
    InvalidDataRead,
    /// Tag `2`: unexpected MessagePack marker `(tag_byte, payload_byte)`.
    TypeMismatch(u8, u8),
    /// Tag `3`: numeric conversion out of range.
    OutOfRange,
    /// Tag `4`: container had more elements than expected (`expected_len`).
    LengthMismatch(u32),
    /// Tag `6`: custom serde error message.
    Syntax(String),
    /// Tag `7`: invalid UTF-8 string payload.
    Utf8Error,
    /// Tag `8`: recursion depth budget reached zero.
    DepthLimitExceeded,
}

impl fmt::Display for ExchangeMiscDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMarkerRead => f.write_str("invalid marker read"),
            Self::InvalidDataRead => f.write_str("invalid data read"),
            Self::TypeMismatch(m0, m1) => write!(f, "type mismatch ([{m0:#04x}, {m1:#04x}])"),
            Self::OutOfRange => f.write_str("out of range"),
            Self::LengthMismatch(n) => write!(f, "length mismatch ({n})"),
            Self::Syntax(msg) => f.write_str(msg),
            Self::Utf8Error => f.write_str("invalid utf-8"),
            Self::DepthLimitExceeded => f.write_str("depth limit exceeded"),
        }
    }
}

impl std::error::Error for ExchangeMiscDecodeError {}

/// Decode `ExchangeMisc` from MessagePack bytes using the `#115` default depth limit (`1024`).
///
/// On success returns `(decoded, remaining_bytes)`.
pub fn decode_exchange_misc(input: &[u8]) -> Result<(ExchangeMisc, usize), ExchangeMiscDecodeError> {
    decode_exchange_misc_with_depth(input, DEFAULT_MAX_DEPTH)
}

/// Decode `ExchangeMisc` from MessagePack bytes with a custom `rmp_serde` depth limit.
///
/// On success returns `(decoded, remaining_bytes)`.
pub fn decode_exchange_misc_with_depth(
    input: &[u8],
    depth: u16,
) -> Result<(ExchangeMisc, usize), ExchangeMiscDecodeError> {
    let (res, rem) = decode_exchange_misc_detailed(input, depth);
    res.map(|val| (val, rem))
}

/// Decode `ExchangeMisc` returning both the `Result` and the exact unread byte count.
pub fn decode_exchange_misc_detailed(
    input: &[u8],
    depth: u16,
) -> (Result<ExchangeMisc, ExchangeMiscDecodeError>, usize) {
    let mut r = Reader::new(input, depth);
    let res = decode_exchange_misc_inner(&mut r);
    (res, r.remaining())
}

// ---------------------------------------------------------------------------
// NaiveDateTime helpers matching #115 chrono::NaiveDateTime
// (`0x472e750` -> `0x1620be0` / `0x1627e60`, table `0x6405668..0x6405818`)
// ---------------------------------------------------------------------------

fn expect_ws_literal(s: &str, expected: char) -> Result<&str, &'static str> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return Err("premature end of input");
    }
    match trimmed.strip_prefix(expected) {
        Some(rest) => Ok(rest),
        None => Err("input contains invalid characters"),
    }
}

fn parse_chrono_year(s: &str) -> Result<(i32, &str), &'static str> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return Err("premature end of input");
    }
    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    let (signed, neg) = match bytes[0] {
        b'-' => {
            pos = 1;
            (true, true)
        }
        b'+' => {
            pos = 1;
            (true, false)
        }
        _ => (false, false),
    };
    let start = pos;
    let max_digits = if signed { usize::MAX } else { 4 };
    let mut acc: i64 = 0;
    let mut overflow = false;
    while pos < bytes.len() && (pos - start) < max_digits && bytes[pos].is_ascii_digit() {
        let d = i64::from(bytes[pos] - b'0');
        if acc > 1_000_000_000 {
            overflow = true;
        } else {
            acc = acc * 10 + d;
        }
        pos += 1;
    }
    if pos == start {
        return if pos >= bytes.len() {
            Err("premature end of input")
        } else {
            Err("input contains invalid characters")
        };
    }
    if overflow {
        return Err("input is out of range");
    }
    let signed_val = if neg { -acc } else { acc };
    i32::try_from(signed_val)
        .map(|y| (y, &trimmed[pos..]))
        .map_err(|_| "input is out of range")
}

fn parse_chrono_u32_2(s: &str, min: u32, max: u32) -> Result<(u32, &str), &'static str> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return Err("premature end of input");
    }
    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    let mut acc: u32 = 0;
    while pos < bytes.len() && pos < 2 && bytes[pos].is_ascii_digit() {
        acc = acc * 10 + u32::from(bytes[pos] - b'0');
        pos += 1;
    }
    if pos == 0 {
        return Err("input contains invalid characters");
    }
    if acc < min || acc > max {
        return Err("input is out of range");
    }
    Ok((acc, &trimmed[pos..]))
}

const fn is_leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

const fn days_in_month(month: u32, leap: bool) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

const fn day_of_year(month: u32, day: u32, leap: bool) -> u32 {
    const CUM_COMMON: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let base = CUM_COMMON[(month - 1) as usize];
    if leap && month > 2 {
        base + day + 1
    } else {
        base + day
    }
}

const fn year_flags(year: i32, leap: bool) -> u8 {
    let y = year as i64;
    let prev = y - 1;
    let leaps_before = prev.div_euclid(4) - prev.div_euclid(100) + prev.div_euclid(400) + 1;
    let days_from_zero = y * 365 + leaps_before;
    // Proleptic 0000-01-01 is Saturday (5 in Mon=0..Sun=6).
    let jan1_mon0 = (days_from_zero + 5).rem_euclid(7) as u8;
    let low3 = ((jan1_mon0 + 5) % 7) + 1;
    if leap { low3 } else { 0x8 | low3 }
}

// ---------------------------------------------------------------------------
// Low-level MessagePack reader mirroring rmp_serde::Deserializer<SliceRead>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum Marker {
    FixPos(u8),
    FixNeg(i8),
    Null,
    Reserved,
    False,
    True,
    FixArray(u8),
    FixMap(u8),
    FixStr(u8),
    Bin8,
    Bin16,
    Bin32,
    Ext8,
    Ext16,
    Ext32,
    F32,
    F64,
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    FixExt1,
    FixExt2,
    FixExt4,
    FixExt8,
    FixExt16,
    Str8,
    Str16,
    Str32,
    Array16,
    Array32,
    Map16,
    Map32,
}

impl Marker {
    const fn from_u8(b: u8) -> Self {
        match b {
            0x00..=0x7f => Self::FixPos(b),
            0x80..=0x8f => Self::FixMap(b & 0x0f),
            0x90..=0x9f => Self::FixArray(b & 0x0f),
            0xa0..=0xbf => Self::FixStr(b & 0x1f),
            0xc0 => Self::Null,
            0xc1 => Self::Reserved,
            0xc2 => Self::False,
            0xc3 => Self::True,
            0xc4 => Self::Bin8,
            0xc5 => Self::Bin16,
            0xc6 => Self::Bin32,
            0xc7 => Self::Ext8,
            0xc8 => Self::Ext16,
            0xc9 => Self::Ext32,
            0xca => Self::F32,
            0xcb => Self::F64,
            0xcc => Self::U8,
            0xcd => Self::U16,
            0xce => Self::U32,
            0xcf => Self::U64,
            0xd0 => Self::I8,
            0xd1 => Self::I16,
            0xd2 => Self::I32,
            0xd3 => Self::I64,
            0xd4 => Self::FixExt1,
            0xd5 => Self::FixExt2,
            0xd6 => Self::FixExt4,
            0xd7 => Self::FixExt8,
            0xd8 => Self::FixExt16,
            0xd9 => Self::Str8,
            0xda => Self::Str16,
            0xdb => Self::Str32,
            0xdc => Self::Array16,
            0xdd => Self::Array32,
            0xde => Self::Map16,
            0xdf => Self::Map32,
            0xe0..=0xff => Self::FixNeg(b as i8),
        }
    }

    const fn raw_pair(self) -> (u8, u8) {
        match self {
            Self::FixPos(v) => (0x00, v),
            Self::FixMap(n) => (0x80, n),
            Self::FixArray(n) => (0x90, n),
            Self::FixStr(n) => (0xa0, n),
            Self::Null => (0xc0, 0),
            Self::Reserved => (0xc1, 0),
            Self::False => (0xc2, 0),
            Self::True => (0xc3, 0),
            Self::Bin8 => (0xc4, 0),
            Self::Bin16 => (0xc5, 0),
            Self::Bin32 => (0xc6, 0),
            Self::Ext8 => (0xc7, 0),
            Self::Ext16 => (0xc8, 0),
            Self::Ext32 => (0xc9, 0),
            Self::F32 => (0xca, 0),
            Self::F64 => (0xcb, 0),
            Self::U8 => (0xcc, 0),
            Self::U16 => (0xcd, 0),
            Self::U32 => (0xce, 0),
            Self::U64 => (0xcf, 0),
            Self::I8 => (0xd0, 0),
            Self::I16 => (0xd1, 0),
            Self::I32 => (0xd2, 0),
            Self::I64 => (0xd3, 0),
            Self::FixExt1 => (0xd4, 0),
            Self::FixExt2 => (0xd5, 0),
            Self::FixExt4 => (0xd6, 0),
            Self::FixExt8 => (0xd7, 0),
            Self::FixExt16 => (0xd8, 0),
            Self::Str8 => (0xd9, 0),
            Self::Str16 => (0xda, 0),
            Self::Str32 => (0xdb, 0),
            Self::Array16 => (0xdc, 0),
            Self::Array32 => (0xdd, 0),
            Self::Map16 => (0xde, 0),
            Self::Map32 => (0xdf, 0),
            Self::FixNeg(v) => (0xe0, v as u8),
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    peeked: Option<Marker>,
    depth: u16,
}

impl<'a> Reader<'a> {
    const fn new(buf: &'a [u8], depth: u16) -> Self {
        Self {
            buf,
            pos: 0,
            peeked: None,
            depth,
        }
    }

    const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn read_marker(&mut self) -> Result<Marker, ExchangeMiscDecodeError> {
        if let Some(m) = self.peeked.take() {
            return Ok(m);
        }
        if self.pos >= self.buf.len() {
            return Err(ExchangeMiscDecodeError::InvalidMarkerRead);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Marker::from_u8(b))
    }

    fn peek_marker(&mut self) -> Result<Marker, ExchangeMiscDecodeError> {
        if let Some(m) = self.peeked {
            return Ok(m);
        }
        let m = self.read_marker()?;
        self.peeked = Some(m);
        Ok(m)
    }

    /// Reads an exact fixed-size primitive payload (`read_exact` drains remaining bytes on EOF).
    fn read_exact_bytes<const N: usize>(&mut self) -> Result<[u8; N], ExchangeMiscDecodeError> {
        if self.remaining() < N {
            self.pos = self.buf.len();
            return Err(ExchangeMiscDecodeError::InvalidDataRead);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(out)
    }

    /// Reads a variable-size slice payload (`SliceRead::read_slice` leaves cursor unchanged on EOF).
    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], ExchangeMiscDecodeError> {
        if self.remaining() < len {
            return Err(ExchangeMiscDecodeError::InvalidDataRead);
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.buf[start..self.pos])
    }

    fn read_u8(&mut self) -> Result<u8, ExchangeMiscDecodeError> {
        Ok(self.read_exact_bytes::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, ExchangeMiscDecodeError> {
        Ok(u16::from_be_bytes(self.read_exact_bytes::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, ExchangeMiscDecodeError> {
        Ok(u32::from_be_bytes(self.read_exact_bytes::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, ExchangeMiscDecodeError> {
        Ok(u64::from_be_bytes(self.read_exact_bytes::<8>()?))
    }

    fn read_i8(&mut self) -> Result<i8, ExchangeMiscDecodeError> {
        Ok(self.read_u8()? as i8)
    }

    fn read_i16(&mut self) -> Result<i16, ExchangeMiscDecodeError> {
        Ok(i16::from_be_bytes(self.read_exact_bytes::<2>()?))
    }

    fn read_i32(&mut self) -> Result<i32, ExchangeMiscDecodeError> {
        Ok(i32::from_be_bytes(self.read_exact_bytes::<4>()?))
    }

    fn read_i64(&mut self) -> Result<i64, ExchangeMiscDecodeError> {
        Ok(i64::from_be_bytes(self.read_exact_bytes::<8>()?))
    }

    fn read_f32(&mut self) -> Result<f32, ExchangeMiscDecodeError> {
        Ok(f32::from_be_bytes(self.read_exact_bytes::<4>()?))
    }

    fn read_f64(&mut self) -> Result<f64, ExchangeMiscDecodeError> {
        Ok(f64::from_be_bytes(self.read_exact_bytes::<8>()?))
    }

    fn enter_depth(&mut self) -> Result<(), ExchangeMiscDecodeError> {
        self.depth = self
            .depth
            .checked_sub(1)
            .ok_or(ExchangeMiscDecodeError::DepthLimitExceeded)?;
        if self.depth == 0 {
            return Err(ExchangeMiscDecodeError::DepthLimitExceeded);
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_add(1);
    }

    fn with_depth<T, F>(&mut self, f: F) -> Result<T, ExchangeMiscDecodeError>
    where
        F: FnOnce(&mut Self) -> Result<T, ExchangeMiscDecodeError>,
    {
        self.enter_depth()?;
        let res = f(self);
        self.leave_depth();
        res
    }

    fn read_str_len(&mut self, marker: Marker) -> Result<usize, ExchangeMiscDecodeError> {
        match marker {
            Marker::FixStr(n) => Ok(usize::from(n)),
            Marker::Str8 => Ok(usize::from(self.read_u8()?)),
            Marker::Str16 => Ok(usize::from(self.read_u16()?)),
            Marker::Str32 => Ok(self.read_u32()? as usize),
            other => Err(type_mismatch(other)),
        }
    }

    fn read_bin_len(&mut self, marker: Marker) -> Result<usize, ExchangeMiscDecodeError> {
        match marker {
            Marker::Bin8 => Ok(usize::from(self.read_u8()?)),
            Marker::Bin16 => Ok(usize::from(self.read_u16()?)),
            Marker::Bin32 => Ok(self.read_u32()? as usize),
            other => Err(type_mismatch(other)),
        }
    }

    fn read_arr_len(&mut self, marker: Marker) -> Result<u32, ExchangeMiscDecodeError> {
        match marker {
            Marker::FixArray(n) => Ok(u32::from(n)),
            Marker::Array16 => Ok(u32::from(self.read_u16()?)),
            Marker::Array32 => self.read_u32(),
            other => Err(type_mismatch(other)),
        }
    }

    fn read_map_len(&mut self, marker: Marker) -> Result<u32, ExchangeMiscDecodeError> {
        match marker {
            Marker::FixMap(n) => Ok(u32::from(n)),
            Marker::Map16 => Ok(u32::from(self.read_u16()?)),
            Marker::Map32 => self.read_u32(),
            other => Err(type_mismatch(other)),
        }
    }

    fn read_ext_len(&mut self, marker: Marker) -> Result<usize, ExchangeMiscDecodeError> {
        match marker {
            Marker::FixExt1 => Ok(1),
            Marker::FixExt2 => Ok(2),
            Marker::FixExt4 => Ok(4),
            Marker::FixExt8 => Ok(8),
            Marker::FixExt16 => Ok(16),
            Marker::Ext8 => Ok(usize::from(self.read_u8()?)),
            Marker::Ext16 => Ok(usize::from(self.read_u16()?)),
            Marker::Ext32 => Ok(self.read_u32()? as usize),
            other => Err(type_mismatch(other)),
        }
    }
}

const fn type_mismatch(marker: Marker) -> ExchangeMiscDecodeError {
    let (m0, m1) = marker.raw_pair();
    ExchangeMiscDecodeError::TypeMismatch(m0, m1)
}

fn syntax(msg: impl Into<String>) -> ExchangeMiscDecodeError {
    ExchangeMiscDecodeError::Syntax(msg.into())
}

/// Format floats matching `serde_core::de::Unexpected::Float` (`WithDecimalPoint`):
/// standard Rust `Display` (never scientific notation), appending `.0` for finite
/// values without a decimal point.
fn format_serde_float<T: fmt::Display>(v: T, is_finite: bool) -> String {
    let mut s = format!("{v}");
    if is_finite && !s.contains('.') {
        s.push_str(".0");
    }
    s
}

/// Produce serde's `invalid type: <unexpected>, expected <expected>` error for any non-matching marker.
fn unexpected_any_error(
    r: &mut Reader<'_>,
    marker: Marker,
    expected: &str,
) -> ExchangeMiscDecodeError {
    let unexpected = match marker {
        Marker::Reserved => return type_mismatch(marker),
        Marker::Null => "unit value".to_string(),
        Marker::False => "boolean `false`".to_string(),
        Marker::True => "boolean `true`".to_string(),
        Marker::FixPos(v) => format!("integer `{v}`"),
        Marker::FixNeg(v) => format!("integer `{v}`"),
        Marker::U8 => match r.read_u8() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::U16 => match r.read_u16() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::U32 => match r.read_u32() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::U64 => match r.read_u64() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::I8 => match r.read_i8() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::I16 => match r.read_i16() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::I32 => match r.read_i32() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::I64 => match r.read_i64() {
            Ok(v) => format!("integer `{v}`"),
            Err(e) => return e,
        },
        Marker::F32 => match r.read_f32() {
            Ok(v) => format!("floating point `{}`", format_serde_float(v, v.is_finite())),
            Err(e) => return e,
        },
        Marker::F64 => match r.read_f64() {
            Ok(v) => format!("floating point `{}`", format_serde_float(v, v.is_finite())),
            Err(e) => return e,
        },
        Marker::FixStr(_) | Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            let len = match r.read_str_len(marker) {
                Ok(n) => n,
                Err(e) => return e,
            };
            let slice = match r.read_slice(len) {
                Ok(b) => b,
                Err(e) => return e,
            };
            match std::str::from_utf8(slice) {
                Ok(s) => format!("string {s:?}"),
                Err(_) => return ExchangeMiscDecodeError::Utf8Error,
            }
        }
        Marker::Bin8 | Marker::Bin16 | Marker::Bin32 => {
            let len = match r.read_bin_len(marker) {
                Ok(n) => n,
                Err(e) => return e,
            };
            if let Err(e) = r.read_slice(len) {
                return e;
            }
            "byte array".to_string()
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            if let Err(e) = r.read_arr_len(marker) {
                return e;
            }
            if let Err(e) = r.enter_depth() {
                return e;
            }
            r.leave_depth();
            "sequence".to_string()
        }
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            if let Err(e) = r.read_map_len(marker) {
                return e;
            }
            if let Err(e) = r.enter_depth() {
                return e;
            }
            r.leave_depth();
            "map".to_string()
        }
        Marker::FixExt1
        | Marker::FixExt2
        | Marker::FixExt4
        | Marker::FixExt8
        | Marker::FixExt16
        | Marker::Ext8
        | Marker::Ext16
        | Marker::Ext32 => {
            if let Err(e) = r.read_ext_len(marker) {
                return e;
            }
            if let Err(e) = r.enter_depth() {
                return e;
            }
            r.leave_depth();
            "newtype struct".to_string()
        }
    };
    syntax(format!("invalid type: {unexpected}, expected {expected}"))
}

// ---------------------------------------------------------------------------
// Generic field-key & IgnoredAny decoders matching rmp_serde
// ---------------------------------------------------------------------------

enum FieldKey<'a> {
    Bytes(&'a [u8]),
    Index(u64),
}

fn decode_field_key<'a>(r: &mut Reader<'a>) -> Result<FieldKey<'a>, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixStr(_) | Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            let len = r.read_str_len(marker)?;
            let slice = r.read_slice(len)?;
            Ok(FieldKey::Bytes(slice))
        }
        Marker::Bin8 | Marker::Bin16 | Marker::Bin32 => {
            let len = r.read_bin_len(marker)?;
            let slice = r.read_slice(len)?;
            Ok(FieldKey::Bytes(slice))
        }
        Marker::FixPos(v) => Ok(FieldKey::Index(u64::from(v))),
        Marker::U8 => Ok(FieldKey::Index(u64::from(r.read_u8()?))),
        Marker::U16 => Ok(FieldKey::Index(u64::from(r.read_u16()?))),
        Marker::U32 => Ok(FieldKey::Index(u64::from(r.read_u32()?))),
        Marker::U64 => Ok(FieldKey::Index(r.read_u64()?)),
        Marker::FixNeg(v) => Err(syntax(format!(
            "invalid type: integer `{v}`, expected field identifier"
        ))),
        Marker::I8 => {
            let v = r.read_i8()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected field identifier"
            )))
        }
        Marker::I16 => {
            let v = r.read_i16()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected field identifier"
            )))
        }
        Marker::I32 => {
            let v = r.read_i32()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected field identifier"
            )))
        }
        Marker::I64 => {
            let v = r.read_i64()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected field identifier"
            )))
        }
        other => Err(unexpected_any_error(r, other, "field identifier")),
    }
}

/// Skip any MessagePack value (`serde::de::IgnoredAny` / `#115` `0x31d5e50`).
fn skip_ignored_any(r: &mut Reader<'_>) -> Result<(), ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::Null | Marker::False | Marker::True | Marker::FixPos(_) | Marker::FixNeg(_) => {
            Ok(())
        }
        Marker::Reserved => Err(type_mismatch(marker)),
        Marker::U8 | Marker::I8 => {
            let _ = r.read_u8()?;
            Ok(())
        }
        Marker::U16 | Marker::I16 => {
            let _ = r.read_u16()?;
            Ok(())
        }
        Marker::U32 | Marker::I32 | Marker::F32 => {
            let _ = r.read_u32()?;
            Ok(())
        }
        Marker::U64 | Marker::I64 | Marker::F64 => {
            let _ = r.read_u64()?;
            Ok(())
        }
        Marker::FixStr(_) | Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            let len = r.read_str_len(marker)?;
            let _ = r.read_slice(len)?;
            Ok(())
        }
        Marker::Bin8 | Marker::Bin16 | Marker::Bin32 => {
            let len = r.read_bin_len(marker)?;
            let _ = r.read_slice(len)?;
            Ok(())
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                for _ in 0..len {
                    skip_ignored_any(r)?;
                }
                Ok(())
            })
        }
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            r.with_depth(|r| {
                for _ in 0..len {
                    skip_ignored_any(r)?;
                    skip_ignored_any(r)?;
                }
                Ok(())
            })
        }
        Marker::FixExt1
        | Marker::FixExt2
        | Marker::FixExt4
        | Marker::FixExt8
        | Marker::FixExt16
        | Marker::Ext8
        | Marker::Ext16
        | Marker::Ext32 => {
            let len = r.read_ext_len(marker)?;
            r.with_depth(|r| {
                // ext newtype struct holds (i8 tag, [u8; len])
                let _tag = r.read_i8()?;
                let _payload = r.read_slice(len)?;
                Ok(())
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Scalar primitive decoders matching rmp_serde typed deserialization
// ---------------------------------------------------------------------------

fn decode_bool(r: &mut Reader<'_>) -> Result<bool, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::False => Ok(false),
        Marker::True => Ok(true),
        Marker::Null => Err(syntax("invalid type: unit value, expected a boolean")),
        Marker::FixPos(v) => Err(syntax(format!("invalid type: integer `{v}`, expected a boolean"))),
        Marker::FixNeg(v) => Err(syntax(format!("invalid type: integer `{v}`, expected a boolean"))),
        Marker::U8 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_u8()?))),
        Marker::U16 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_u16()?))),
        Marker::U32 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_u32()?))),
        Marker::U64 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_u64()?))),
        Marker::I8 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_i8()?))),
        Marker::I16 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_i16()?))),
        Marker::I32 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_i32()?))),
        Marker::I64 => Err(syntax(format!("invalid type: integer `{}`, expected a boolean", r.read_i64()?))),
        Marker::F32 => {
            let v = r.read_f32()?;
            Err(syntax(format!(
                "invalid type: floating point `{}`, expected a boolean",
                format_serde_float(v, v.is_finite())
            )))
        }
        Marker::F64 => {
            let v = r.read_f64()?;
            Err(syntax(format!(
                "invalid type: floating point `{}`, expected a boolean",
                format_serde_float(v, v.is_finite())
            )))
        }
        other => Err(type_mismatch(other)),
    }
}

fn decode_u64_typed(r: &mut Reader<'_>, expected: &str) -> Result<u64, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixPos(v) => Ok(u64::from(v)),
        Marker::U8 => Ok(u64::from(r.read_u8()?)),
        Marker::U16 => Ok(u64::from(r.read_u16()?)),
        Marker::U32 => Ok(u64::from(r.read_u32()?)),
        Marker::U64 => r.read_u64(),
        Marker::FixNeg(v) => Err(syntax(format!("invalid value: integer `{v}`, expected {expected}"))),
        Marker::I8 => {
            let v = r.read_i8()?;
            u64::try_from(v)
                .map_err(|_| syntax(format!("invalid value: integer `{v}`, expected {expected}")))
        }
        Marker::I16 => {
            let v = r.read_i16()?;
            u64::try_from(v)
                .map_err(|_| syntax(format!("invalid value: integer `{v}`, expected {expected}")))
        }
        Marker::I32 => {
            let v = r.read_i32()?;
            u64::try_from(v)
                .map_err(|_| syntax(format!("invalid value: integer `{v}`, expected {expected}")))
        }
        Marker::I64 => {
            let v = r.read_i64()?;
            u64::try_from(v)
                .map_err(|_| syntax(format!("invalid value: integer `{v}`, expected {expected}")))
        }
        Marker::Null => Err(syntax(format!("invalid type: unit value, expected {expected}"))),
        Marker::False => Err(syntax(format!("invalid type: boolean `false`, expected {expected}"))),
        Marker::True => Err(syntax(format!("invalid type: boolean `true`, expected {expected}"))),
        Marker::F32 => {
            let v = r.read_f32()?;
            Err(syntax(format!(
                "invalid type: floating point `{}`, expected {expected}",
                format_serde_float(v, v.is_finite())
            )))
        }
        Marker::F64 => {
            let v = r.read_f64()?;
            Err(syntax(format!(
                "invalid type: floating point `{}`, expected {expected}",
                format_serde_float(v, v.is_finite())
            )))
        }
        other => Err(type_mismatch(other)),
    }
}

fn decode_u8_typed(r: &mut Reader<'_>) -> Result<u8, ExchangeMiscDecodeError> {
    let v = decode_u64_typed(r, "u8")?;
    u8::try_from(v).map_err(|_| syntax(format!("invalid value: integer `{v}`, expected u8")))
}

fn decode_nonzero_u64(r: &mut Reader<'_>) -> Result<NonZeroU64, ExchangeMiscDecodeError> {
    let v = decode_u64_typed(r, "a nonzero u64")?;
    NonZeroU64::new(v)
        .ok_or_else(|| syntax("invalid value: integer `0`, expected a nonzero u64"))
}

fn decode_f64_typed(r: &mut Reader<'_>) -> Result<f64, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::F64 => r.read_f64(),
        Marker::F32 => Ok(f64::from(r.read_f32()?)),
        Marker::FixPos(v) => Ok(f64::from(v)),
        Marker::FixNeg(v) => Ok(f64::from(v)),
        Marker::U8 => Ok(f64::from(r.read_u8()?)),
        Marker::U16 => Ok(f64::from(r.read_u16()?)),
        Marker::U32 => Ok(f64::from(r.read_u32()?)),
        Marker::U64 => Ok(r.read_u64()? as f64),
        Marker::I8 => Ok(f64::from(r.read_i8()?)),
        Marker::I16 => Ok(f64::from(r.read_i16()?)),
        Marker::I32 => Ok(f64::from(r.read_i32()?)),
        Marker::I64 => Ok(r.read_i64()? as f64),
        Marker::Null => Err(syntax("invalid type: unit value, expected f64")),
        Marker::False => Err(syntax("invalid type: boolean `false`, expected f64")),
        Marker::True => Err(syntax("invalid type: boolean `true`, expected f64")),
        other => Err(type_mismatch(other)),
    }
}

// ---------------------------------------------------------------------------
// Domain-type decoders matching #115 callees
// ---------------------------------------------------------------------------

const H160_EXPECTED: &str =
    "a (both 0x-prefixed or not) hex string or byte array containing 20 bytes";

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode `User` / `CValidator` / `H160` (`#115` `0x32e36c0`).
fn decode_address(r: &mut Reader<'_>) -> Result<Address, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::Bin8 | Marker::Bin16 | Marker::Bin32 => {
            let len = r.read_bin_len(marker)?;
            let slice = r.read_slice(len)?;
            if slice.len() != 20 {
                return Err(syntax(format!(
                    "invalid length {}, expected {H160_EXPECTED}",
                    slice.len()
                )));
            }
            let mut out = [0u8; 20];
            out.copy_from_slice(slice);
            Ok(out)
        }
        Marker::FixStr(_) | Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            let len = r.read_str_len(marker)?;
            let slice = r.read_slice(len)?;
            let s = std::str::from_utf8(slice).map_err(|_| ExchangeMiscDecodeError::Utf8Error)?;
            let (stripped, base_offset) = match s.strip_prefix("0x") {
                Some(rest) => (rest, 2usize),
                None => (s, 0usize),
            };
            if stripped.len() != 40 {
                return Err(syntax(format!(
                    "invalid length {}, expected {H160_EXPECTED}",
                    stripped.len()
                )));
            }
            let sb = stripped.as_bytes();
            let mut out = [0u8; 20];
            for idx in 0..20 {
                let hi_byte = sb[idx * 2];
                let hi = match decode_hex_nibble(hi_byte) {
                    Some(v) => v,
                    None => {
                        return Err(syntax(format!(
                            "invalid hex character: {}, at {}",
                            char::from(hi_byte),
                            base_offset + idx * 2
                        )));
                    }
                };
                let lo_byte = sb[idx * 2 + 1];
                let lo = match decode_hex_nibble(lo_byte) {
                    Some(v) => v,
                    None => {
                        return Err(syntax(format!(
                            "invalid hex character: {}, at {}",
                            char::from(lo_byte),
                            base_offset + idx * 2 + 1
                        )));
                    }
                };
                out[idx] = (hi << 4) | lo;
            }
            Ok(out)
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                let mut out = [0u8; 20];
                for slot in out.iter_mut().take(len as usize) {
                    *slot = decode_u8_typed(r)?;
                }
                for _ in 20..(len as usize) {
                    let _ = decode_u8_typed(r)?;
                }
                if len != 20 {
                    return Err(syntax(format!(
                        "invalid length {len}, expected {H160_EXPECTED}"
                    )));
                }
                Ok(out)
            })
        }
        other => Err(unexpected_any_error(r, other, H160_EXPECTED)),
    }
}

/// Decode unit-only two-variant enum (`AccountType` `0x2f396c0` / `OracleSource` `0x2f3d6a0`).
fn decode_unit_enum2<T: Copy>(
    r: &mut Reader<'_>,
    variants: [(&str, T); 2],
) -> Result<T, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            if len != 1 {
                return Err(ExchangeMiscDecodeError::LengthMismatch(len));
            }
            // `#115` inlined `deserialize_enum` does not decrement `depth` for 1-entry enum maps.
            let val = decode_enum2_ident(r, variants)?;
            let unit_m = r.read_marker()?;
            match unit_m {
                Marker::Null => Ok(val),
                other => Err(type_mismatch(other)),
            }
        }
        other => {
            r.peeked = Some(other);
            decode_enum2_ident(r, variants)
        }
    }
}

fn decode_enum2_ident<T: Copy>(
    r: &mut Reader<'_>,
    variants: [(&str, T); 2],
) -> Result<T, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixStr(_) | Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            let len = r.read_str_len(marker)?;
            let slice = r.read_slice(len)?;
            let s = std::str::from_utf8(slice).map_err(|_| ExchangeMiscDecodeError::Utf8Error)?;
            if s == variants[0].0 {
                Ok(variants[0].1)
            } else if s == variants[1].0 {
                Ok(variants[1].1)
            } else {
                Err(syntax(format!(
                    "unknown variant `{s}`, expected `{}` or `{}`",
                    variants[0].0, variants[1].0
                )))
            }
        }
        Marker::Bin8 | Marker::Bin16 | Marker::Bin32 => {
            let len = r.read_bin_len(marker)?;
            let slice = r.read_slice(len)?;
            if slice == variants[0].0.as_bytes() {
                Ok(variants[0].1)
            } else if slice == variants[1].0.as_bytes() {
                Ok(variants[1].1)
            } else {
                let s = String::from_utf8_lossy(slice);
                Err(syntax(format!(
                    "unknown variant `{s}`, expected `{}` or `{}`",
                    variants[0].0, variants[1].0
                )))
            }
        }
        Marker::FixPos(v) => map_enum2_idx(u64::from(v), variants),
        Marker::U8 => map_enum2_idx(u64::from(r.read_u8()?), variants),
        Marker::U16 => map_enum2_idx(u64::from(r.read_u16()?), variants),
        Marker::U32 => map_enum2_idx(u64::from(r.read_u32()?), variants),
        Marker::U64 => map_enum2_idx(r.read_u64()?, variants),
        Marker::FixNeg(v) => Err(syntax(format!(
            "invalid type: integer `{v}`, expected variant identifier"
        ))),
        Marker::I8 => {
            let v = r.read_i8()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected variant identifier"
            )))
        }
        Marker::I16 => {
            let v = r.read_i16()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected variant identifier"
            )))
        }
        Marker::I32 => {
            let v = r.read_i32()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected variant identifier"
            )))
        }
        Marker::I64 => {
            let v = r.read_i64()?;
            Err(syntax(format!(
                "invalid type: integer `{v}`, expected variant identifier"
            )))
        }
        other => Err(unexpected_any_error(r, other, "variant identifier")),
    }
}

fn map_enum2_idx<T: Copy>(
    idx: u64,
    variants: [(&str, T); 2],
) -> Result<T, ExchangeMiscDecodeError> {
    match idx {
        0 => Ok(variants[0].1),
        1 => Ok(variants[1].1),
        other => Err(syntax(format!(
            "invalid value: integer `{other}`, expected variant index 0 <= i < 2"
        ))),
    }
}

/// Decode `Map<K, V>` (`#115` `0x318abf0` / `0x32b7490`): accepts map or seq of 2-tuples, rejects dup keys.
fn decode_unique_map<K, V, FK, FV>(
    r: &mut Reader<'_>,
    mut decode_key: FK,
    mut decode_val: FV,
) -> Result<BTreeMap<K, V>, ExchangeMiscDecodeError>
where
    K: Ord,
    FK: FnMut(&mut Reader<'_>) -> Result<K, ExchangeMiscDecodeError>,
    FV: FnMut(&mut Reader<'_>) -> Result<V, ExchangeMiscDecodeError>,
{
    let marker = r.read_marker()?;
    match marker {
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            r.with_depth(|r| {
                let mut out = BTreeMap::new();
                for _ in 0..len {
                    let k = decode_key(r)?;
                    let v = decode_val(r)?;
                    if out.insert(k, v).is_some() {
                        return Err(syntax("duplicate key"));
                    }
                }
                Ok(out)
            })
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                let mut out = BTreeMap::new();
                for _ in 0..len {
                    let pair_m = r.read_marker()?;
                    match pair_m {
                        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
                            let plen = r.read_arr_len(pair_m)?;
                            r.with_depth(|r| {
                                if plen == 0 {
                                    return Err(syntax(
                                        "invalid length 0, expected a tuple of size 2",
                                    ));
                                }
                                let k = decode_key(r)?;
                                if plen == 1 {
                                    return Err(syntax(
                                        "invalid length 1, expected a tuple of size 2",
                                    ));
                                }
                                let v = decode_val(r)?;
                                if plen > 2 {
                                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                                }
                                if out.insert(k, v).is_some() {
                                    return Err(syntax("duplicate key"));
                                }
                                Ok(())
                            })?;
                        }
                        other => {
                            return Err(unexpected_any_error(r, other, "a tuple of size 2"));
                        }
                    }
                }
                Ok(out)
            })
        }
        other => Err(unexpected_any_error(
            r,
            other,
            "a map or a sequence of tuples",
        )),
    }
}

/// Field 0 (`uta`): `Map<User, (u64, AccountType)>`.
fn decode_uta(
    r: &mut Reader<'_>,
) -> Result<BTreeMap<Address, (u64, AccountType)>, ExchangeMiscDecodeError> {
    decode_unique_map(r, decode_address, decode_uta_value)
}

fn decode_uta_value(r: &mut Reader<'_>) -> Result<(u64, AccountType), ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax("invalid length 0, expected a tuple of size 2"));
                }
                let amount = decode_u64_typed(r, "u64")?;
                if len == 1 {
                    return Err(syntax("invalid length 1, expected a tuple of size 2"));
                }
                let kind = decode_unit_enum2(
                    r,
                    [
                        ("technical", AccountType::Technical),
                        ("treasury", AccountType::Treasury),
                    ],
                )?;
                if len > 2 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                }
                Ok((amount, kind))
            })
        }
        other => Err(unexpected_any_error(r, other, "a tuple of size 2")),
    }
}

/// Decode `PxPriv` (`#115` `0x2f629c0` + `0x3bd0300`).
fn decode_oracle_px(r: &mut Reader<'_>) -> Result<OraclePx, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixPos(v) => px_from_u64(u64::from(v)),
        Marker::U8 => px_from_u64(u64::from(r.read_u8()?)),
        Marker::U16 => px_from_u64(u64::from(r.read_u16()?)),
        Marker::U32 => px_from_u64(u64::from(r.read_u32()?)),
        Marker::U64 => px_from_u64(r.read_u64()?),
        Marker::FixNeg(v) => px_from_i64(i64::from(v)),
        Marker::I8 => px_from_i64(i64::from(r.read_i8()?)),
        Marker::I16 => px_from_i64(i64::from(r.read_i16()?)),
        Marker::I32 => px_from_i64(i64::from(r.read_i32()?)),
        Marker::I64 => px_from_i64(r.read_i64()?),
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax("invalid length 0, expected NonZeroU64 for PxPriv"));
                }
                let val = decode_nonzero_u64(r)?;
                if len >= 2 {
                    // Legacy `(NonZeroU64, PhantomData<A>)` 2-tuple skips 1 trailing element (`0x3bd0424`).
                    skip_ignored_any(r)?;
                }
                if len > 2 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                }
                Ok(OraclePx(val))
            })
        }
        other => Err(unexpected_any_error(r, other, "NonZeroU64 for PxPriv")),
    }
}

fn px_from_u64(v: u64) -> Result<OraclePx, ExchangeMiscDecodeError> {
    NonZeroU64::new(v)
        .map(OraclePx)
        .ok_or_else(|| syntax("invalid value 0 for PxPriv when visiting u64"))
}

fn px_from_i64(v: i64) -> Result<OraclePx, ExchangeMiscDecodeError> {
    let u = u64::try_from(v).map_err(|_| {
        syntax(format!(
            "invalid value {v} for PxPriv converting to intermediate u64 when visiting i64"
        ))
    })?;
    NonZeroU64::new(u)
        .map(OraclePx)
        .ok_or_else(|| syntax("invalid value 0 for PxPriv when visiting i64"))
}

fn decode_oracle_pair_vec(r: &mut Reader<'_>) -> Result<Vec<(u64, OraclePx)>, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                let mut out = Vec::with_capacity((len as usize).min(4096));
                for _ in 0..len {
                    let elem_m = r.read_marker()?;
                    match elem_m {
                        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
                            let elen = r.read_arr_len(elem_m)?;
                            r.with_depth(|r| {
                                if elen == 0 {
                                    return Err(syntax(
                                        "invalid length 0, expected a tuple of size 2",
                                    ));
                                }
                                let asset = decode_u64_typed(r, "u64")?;
                                if elen == 1 {
                                    return Err(syntax(
                                        "invalid length 1, expected a tuple of size 2",
                                    ));
                                }
                                let px = decode_oracle_px(r)?;
                                if elen > 2 {
                                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                                }
                                out.push((asset, px));
                                Ok(())
                            })?;
                        }
                        other => return Err(unexpected_any_error(r, other, "a tuple of size 2")),
                    }
                }
                Ok(out)
            })
        }
        other => Err(unexpected_any_error(r, other, "a sequence")),
    }
}

fn decode_oracle_kind_map(
    r: &mut Reader<'_>,
) -> Result<[Vec<(u64, OraclePx)>; 3], ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax("invalid length 0, expected an array of length 3"));
                }
                let a = decode_oracle_pair_vec(r)?;
                if len == 1 {
                    return Err(syntax("invalid length 1, expected an array of length 3"));
                }
                let b = decode_oracle_pair_vec(r)?;
                if len == 2 {
                    return Err(syntax("invalid length 2, expected an array of length 3"));
                }
                let c = decode_oracle_pair_vec(r)?;
                if len > 3 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(3));
                }
                Ok([a, b, c])
            })
        }
        other => Err(unexpected_any_error(r, other, "an array of length 3")),
    }
}

fn decode_oracle_source(r: &mut Reader<'_>) -> Result<OracleSource, ExchangeMiscDecodeError> {
    decode_unit_enum2(
        r,
        [
            ("Oracle", OracleSource::Oracle),
            ("ReferenceOracle", OracleSource::ReferenceOracle),
        ],
    )
}

/// Field 1 (`mou`): `OracleUpdates` (`#115` `0x3296e10`).
fn decode_mou(r: &mut Reader<'_>) -> Result<OracleUpdates, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            r.with_depth(|r| {
                let mut u: Option<[Vec<(u64, OraclePx)>; 3]> = None;
                let mut l: Option<OracleSource> = None;
                for _ in 0..len {
                    match decode_field_key(r)? {
                        FieldKey::Bytes(b"u") | FieldKey::Index(0) => {
                            if u.is_some() {
                                return Err(syntax("duplicate field `u`"));
                            }
                            u = Some(decode_oracle_kind_map(r)?);
                        }
                        FieldKey::Bytes(b"l") | FieldKey::Index(1) => {
                            if l.is_some() {
                                return Err(syntax("duplicate field `l`"));
                            }
                            l = Some(decode_oracle_source(r)?);
                        }
                        _ => skip_ignored_any(r)?,
                    }
                }
                let updates = u.ok_or_else(|| syntax("missing field `u`"))?;
                let source = l.ok_or_else(|| syntax("missing field `l`"))?;
                Ok(OracleUpdates { updates, source })
            })
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax(
                        "invalid length 0, expected struct OracleUpdates with 2 elements",
                    ));
                }
                let updates = decode_oracle_kind_map(r)?;
                if len == 1 {
                    return Err(syntax(
                        "invalid length 1, expected struct OracleUpdates with 2 elements",
                    ));
                }
                let source = decode_oracle_source(r)?;
                if len > 2 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                }
                Ok(OracleUpdates { updates, source })
            })
        }
        other => Err(unexpected_any_error(r, other, "struct OracleUpdates")),
    }
}

/// Field 2 (`sgd`): `Option<DurationSeconds>` (`#115` `0x2f404c0` -> `0x46f3cb0`).
fn decode_sgd(r: &mut Reader<'_>) -> Result<Option<DurationSeconds>, ExchangeMiscDecodeError> {
    if matches!(r.peek_marker()?, Marker::Null) {
        let _ = r.read_marker()?;
        return Ok(None);
    }
    let v = decode_f64_typed(r)?;
    DurationSeconds::new(v)
        .map(Some)
        .ok_or_else(|| syntax("invalid Duration"))
}

/// Field 3 (`sog`): `BucketGuard` (`#115` `0x2f413a0`).
fn decode_sog(r: &mut Reader<'_>) -> Result<BucketGuard, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            r.with_depth(|r| {
                let mut last_bucket: Option<u64> = None;
                let mut bucket_millis: Option<NonZeroU64> = None;
                for _ in 0..len {
                    match decode_field_key(r)? {
                        FieldKey::Bytes(b"last_bucket") | FieldKey::Index(0) => {
                            if last_bucket.is_some() {
                                return Err(syntax("duplicate field `last_bucket`"));
                            }
                            last_bucket = Some(decode_u64_typed(r, "u64")?);
                        }
                        FieldKey::Bytes(b"bucket_millis") | FieldKey::Index(1) => {
                            if bucket_millis.is_some() {
                                return Err(syntax("duplicate field `bucket_millis`"));
                            }
                            bucket_millis = Some(decode_nonzero_u64(r)?);
                        }
                        _ => skip_ignored_any(r)?,
                    }
                }
                let last_bucket =
                    last_bucket.ok_or_else(|| syntax("missing field `last_bucket`"))?;
                let bucket_millis =
                    bucket_millis.ok_or_else(|| syntax("missing field `bucket_millis`"))?;
                Ok(BucketGuard {
                    last_bucket,
                    bucket_millis,
                })
            })
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax(
                        "invalid length 0, expected struct BucketGuard with 2 elements",
                    ));
                }
                let last_bucket = decode_u64_typed(r, "u64")?;
                if len == 1 {
                    return Err(syntax(
                        "invalid length 1, expected struct BucketGuard with 2 elements",
                    ));
                }
                let bucket_millis = decode_nonzero_u64(r)?;
                if len > 2 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                }
                Ok(BucketGuard {
                    last_bucket,
                    bucket_millis,
                })
            })
        }
        other => Err(unexpected_any_error(r, other, "struct BucketGuard")),
    }
}

/// Field 6 (`i`): `Option<(u64, bool)>` (`#115` `0x2f3f030`).
fn decode_i(r: &mut Reader<'_>) -> Result<Option<(u64, bool)>, ExchangeMiscDecodeError> {
    if matches!(r.peek_marker()?, Marker::Null) {
        let _ = r.read_marker()?;
        return Ok(None);
    }
    let marker = r.read_marker()?;
    match marker {
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax("invalid length 0, expected a tuple of size 2"));
                }
                let h = decode_u64_typed(r, "u64")?;
                if len == 1 {
                    return Err(syntax("invalid length 1, expected a tuple of size 2"));
                }
                let flag = decode_bool(r)?;
                if len > 2 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                }
                Ok(Some((h, flag)))
            })
        }
        other => Err(unexpected_any_error(r, other, "a tuple of size 2")),
    }
}

/// Field 8 (`pmc`) and `vpv[].time`: `NaiveDateTime115`
/// (`#115` `0x2f6ca60 -> 0x2f6fa30 -> 0x472e750 -> 0x1620be0 / 0x1627e60`).
fn decode_time(r: &mut Reader<'_>) -> Result<NaiveDateTime115, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixStr(_) | Marker::Str8 | Marker::Str16 | Marker::Str32 => {
            let len = r.read_str_len(marker)?;
            let slice = r.read_slice(len)?;
            let s = std::str::from_utf8(slice).map_err(|_| ExchangeMiscDecodeError::Utf8Error)?;
            NaiveDateTime115::parse_iso(s).map_err(syntax)
        }
        other => Err(unexpected_any_error(
            r,
            other,
            "a formatted date and time string",
        )),
    }
}

/// Field 9 (`sre`): `BTreeSet<Address>` (`#115` `0x325ec80`).
fn decode_sre(r: &mut Reader<'_>) -> Result<BTreeSet<Address>, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                let mut out = BTreeSet::new();
                for _ in 0..len {
                    out.insert(decode_address(r)?);
                }
                Ok(out)
            })
        }
        other => Err(unexpected_any_error(r, other, "a sequence")),
    }
}

fn decode_opt_address(r: &mut Reader<'_>) -> Result<Option<Address>, ExchangeMiscDecodeError> {
    if matches!(r.peek_marker()?, Marker::Null) {
        let _ = r.read_marker()?;
        return Ok(None);
    }
    decode_address(r).map(Some)
}

/// `vpv` value: `PublisherVisorVersionReport` (`#115` `0x3101700`).
fn decode_visor_report(
    r: &mut Reader<'_>,
) -> Result<PublisherVisorVersionReport, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            r.with_depth(|r| {
                let mut version: Option<Option<Address>> = None;
                let mut time: Option<NaiveDateTime115> = None;
                for _ in 0..len {
                    match decode_field_key(r)? {
                        FieldKey::Bytes(b"version") | FieldKey::Index(0) => {
                            if version.is_some() {
                                return Err(syntax("duplicate field `version`"));
                            }
                            version = Some(decode_opt_address(r)?);
                        }
                        FieldKey::Bytes(b"time") | FieldKey::Index(1) => {
                            if time.is_some() {
                                return Err(syntax("duplicate field `time`"));
                            }
                            time = Some(decode_time(r)?);
                        }
                        _ => skip_ignored_any(r)?,
                    }
                }
                let time = time.ok_or_else(|| syntax("missing field `time`"))?;
                Ok(PublisherVisorVersionReport {
                    version: version.flatten(),
                    time,
                })
            })
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| {
                if len == 0 {
                    return Err(syntax(
                        "invalid length 0, expected struct PublisherVisorVersionReport with 2 elements",
                    ));
                }
                let version = decode_opt_address(r)?;
                if len == 1 {
                    return Err(syntax(
                        "invalid length 1, expected struct PublisherVisorVersionReport with 2 elements",
                    ));
                }
                let time = decode_time(r)?;
                if len > 2 {
                    return Err(ExchangeMiscDecodeError::LengthMismatch(2));
                }
                Ok(PublisherVisorVersionReport { version, time })
            })
        }
        other => Err(unexpected_any_error(
            r,
            other,
            "struct PublisherVisorVersionReport",
        )),
    }
}

/// Field 10 (`vpv`): `Map<CValidator, PublisherVisorVersionReport>` (`#115` `0x32b7490`).
fn decode_vpv(
    r: &mut Reader<'_>,
) -> Result<BTreeMap<Address, PublisherVisorVersionReport>, ExchangeMiscDecodeError> {
    decode_unique_map(r, decode_address, decode_visor_report)
}

// ---------------------------------------------------------------------------
// Top-level 12-field ExchangeMisc decoder (`#115` `0x31050e0`)
// ---------------------------------------------------------------------------

fn decode_exchange_misc_inner(r: &mut Reader<'_>) -> Result<ExchangeMisc, ExchangeMiscDecodeError> {
    let marker = r.read_marker()?;
    match marker {
        Marker::FixMap(_) | Marker::Map16 | Marker::Map32 => {
            let len = r.read_map_len(marker)?;
            r.with_depth(|r| decode_exchange_misc_map(r, len))
        }
        Marker::FixArray(_) | Marker::Array16 | Marker::Array32 => {
            let len = r.read_arr_len(marker)?;
            r.with_depth(|r| decode_exchange_misc_seq(r, len))
        }
        other => Err(unexpected_any_error(r, other, "struct ExchangeMisc")),
    }
}

fn decode_exchange_misc_map(
    r: &mut Reader<'_>,
    len: u32,
) -> Result<ExchangeMisc, ExchangeMiscDecodeError> {
    let mut uta: Option<BTreeMap<Address, (u64, AccountType)>> = None;
    let mut mou: Option<OracleUpdates> = None;
    let mut sgd: Option<Option<DurationSeconds>> = None;
    let mut sog: Option<BucketGuard> = None;
    let mut tde: Option<bool> = None;
    let mut tce: Option<bool> = None;
    let mut i_field: Option<Option<(u64, bool)>> = None;
    let mut mtpt: Option<u64> = None;
    let mut pmc: Option<NaiveDateTime115> = None;
    let mut sre: Option<BTreeSet<Address>> = None;
    let mut vpv: Option<BTreeMap<Address, PublisherVisorVersionReport>> = None;
    let mut aci: Option<NonZeroU64> = None;

    for _ in 0..len {
        match decode_field_key(r)? {
            FieldKey::Bytes(b"uta") | FieldKey::Index(0) => {
                if uta.is_some() {
                    return Err(syntax("duplicate field `uta`"));
                }
                uta = Some(decode_uta(r)?);
            }
            FieldKey::Bytes(b"mou") | FieldKey::Index(1) => {
                if mou.is_some() {
                    return Err(syntax("duplicate field `mou`"));
                }
                mou = Some(decode_mou(r)?);
            }
            FieldKey::Bytes(b"sgd") | FieldKey::Index(2) => {
                if sgd.is_some() {
                    return Err(syntax("duplicate field `sgd`"));
                }
                sgd = Some(decode_sgd(r)?);
            }
            FieldKey::Bytes(b"sog") | FieldKey::Index(3) => {
                if sog.is_some() {
                    return Err(syntax("duplicate field `sog`"));
                }
                sog = Some(decode_sog(r)?);
            }
            FieldKey::Bytes(b"tde") | FieldKey::Index(4) => {
                if tde.is_some() {
                    return Err(syntax("duplicate field `tde`"));
                }
                tde = Some(decode_bool(r)?);
            }
            FieldKey::Bytes(b"tce") | FieldKey::Index(5) => {
                if tce.is_some() {
                    return Err(syntax("duplicate field `tce`"));
                }
                tce = Some(decode_bool(r)?);
            }
            FieldKey::Bytes(b"i") | FieldKey::Index(6) => {
                if i_field.is_some() {
                    return Err(syntax("duplicate field `i`"));
                }
                i_field = Some(decode_i(r)?);
            }
            FieldKey::Bytes(b"mtpt") | FieldKey::Index(7) => {
                if mtpt.is_some() {
                    return Err(syntax("duplicate field `mtpt`"));
                }
                mtpt = Some(decode_u64_typed(r, "usize")?);
            }
            FieldKey::Bytes(b"pmc") | FieldKey::Index(8) => {
                if pmc.is_some() {
                    return Err(syntax("duplicate field `pmc`"));
                }
                pmc = Some(decode_time(r)?);
            }
            FieldKey::Bytes(b"sre") | FieldKey::Index(9) => {
                if sre.is_some() {
                    return Err(syntax("duplicate field `sre`"));
                }
                sre = Some(decode_sre(r)?);
            }
            FieldKey::Bytes(b"vpv") | FieldKey::Index(10) => {
                if vpv.is_some() {
                    return Err(syntax("duplicate field `vpv`"));
                }
                vpv = Some(decode_vpv(r)?);
            }
            FieldKey::Bytes(b"aci") | FieldKey::Index(11) => {
                if aci.is_some() {
                    return Err(syntax("duplicate field `aci`"));
                }
                aci = Some(decode_nonzero_u64(r)?);
            }
            _ => skip_ignored_any(r)?,
        }
    }

    let uta = uta.ok_or_else(|| syntax("missing field `uta`"))?;
    let mou = mou.ok_or_else(|| syntax("missing field `mou`"))?;
    Ok(ExchangeMisc {
        uta,
        mou,
        sgd: sgd.flatten(),
        sog: sog.unwrap_or_default(),
        tde: tde.unwrap_or(false),
        tce: tce.unwrap_or(true),
        i: i_field.flatten(),
        mtpt: mtpt.unwrap_or(DEFAULT_MTPT),
        pmc: pmc.unwrap_or_default(),
        sre: sre.unwrap_or_default(),
        vpv: vpv.unwrap_or_default(),
        aci: aci.unwrap_or_else(|| NonZeroU64::new(DEFAULT_ACI).expect("1000 is non-zero")),
    })
}

fn decode_exchange_misc_seq(
    r: &mut Reader<'_>,
    len: u32,
) -> Result<ExchangeMisc, ExchangeMiscDecodeError> {
    if len == 0 {
        return Err(syntax(
            "invalid length 0, expected struct ExchangeMisc with 12 elements",
        ));
    }
    let uta = decode_uta(r)?;
    if len == 1 {
        return Err(syntax(
            "invalid length 1, expected struct ExchangeMisc with 12 elements",
        ));
    }
    let mou = decode_mou(r)?;
    let sgd = if len > 2 { decode_sgd(r)? } else { None };
    let sog = if len > 3 {
        decode_sog(r)?
    } else {
        BucketGuard::default()
    };
    let tde = if len > 4 { decode_bool(r)? } else { false };
    let tce = if len > 5 { decode_bool(r)? } else { true };
    let i = if len > 6 { decode_i(r)? } else { None };
    let mtpt = if len > 7 {
        decode_u64_typed(r, "usize")?
    } else {
        DEFAULT_MTPT
    };
    let pmc = if len > 8 {
        decode_time(r)?
    } else {
        NaiveDateTime115::default()
    };
    let sre = if len > 9 {
        decode_sre(r)?
    } else {
        BTreeSet::new()
    };
    let vpv = if len > 10 {
        decode_vpv(r)?
    } else {
        BTreeMap::new()
    };
    let aci = if len > 11 {
        decode_nonzero_u64(r)?
    } else {
        NonZeroU64::new(DEFAULT_ACI).expect("1000 is non-zero")
    };
    if len > 12 {
        return Err(ExchangeMiscDecodeError::LengthMismatch(12));
    }

    Ok(ExchangeMisc {
        uta,
        mou,
        sgd,
        sog,
        tde,
        tce,
        i,
        mtpt,
        pmc,
        sre,
        vpv,
        aci,
    })
}
