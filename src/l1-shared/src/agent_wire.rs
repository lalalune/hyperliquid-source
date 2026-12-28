//! Pure-Rust reconstruction of node #115 `MainAgent` and `ExtraAgent` wire serializers.
//!
//! Anchored to Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), with offline
//! `tools/x86_115.py` emulation evidence in
//! `research/work-items/RE-010-i3914-agent-wire-emulation-115/`:
//!
//! - `0x3be9170..0x3be9435` (`709 B`): `MainAgent` pretty JSON (`serde_json` `PrettyFormatter`)
//! - `0x3be99b0..0x3be9cb5` (`773 B`): `ExtraAgent` pretty JSON (`serde_json` `PrettyFormatter`)
//! - `0x3be8dd0` and `0x3be8ff0`: MainAgent MessagePack with owned and borrowed buffers.
//!   The paired copies and borrowed ExtraAgent paths are checked in
//!   `research/work-items/RE-001-i3914-agent-wire-copies-115/`.
//! - `0x3be94c0..0x3be97c3` (`771 B`): `ExtraAgent` MessagePack struct-map (`+0x1b == 1`) /
//!   struct-array (`+0x1b == 0`) serializer (`rmp_serde`)
//!
//! Observed wire rules across these serializers:
//! - `MainAgent` fields in order: optional `"v"` (`valid_until`, omitted when `None`) and
//!   required `"a"` (lowercase `"0x"`-prefixed 20-byte hex address via `0x2eabb50`).
//! - `ExtraAgent` fields in order: optional `"n"` (`name`, omitted when empty), optional `"v"`
//!   (`valid_until`, omitted when `None`), and required `"a"` (lowercase `"0x"`-prefixed 20-byte
//!   hex address).
//! - In MessagePack array mode (`+0x1b == 0`), empty `name` and `None` `valid_until` are still
//!   omitted, emitting fixarray headers `0x91`, `0x92`, or `0x93` (`0x3be94d7..0x3be94f6`).
//!   In map mode (`+0x1b == 1`), fixmap headers `0x81`, `0x82`, or `0x83` are emitted with
//!   1-byte fixstr keys `"n"` (`0xa1 0x6e`), `"v"` (`0xa1 0x76`), and `"a"` (`0xa1 0x61`).
//! - `valid_until` uses `chrono::NaiveDateTime` ISO-8601 formatting (`0x1628bc0` + `'T'` +
//!   `0x162a760`): 4-digit zero-padded years for `0..=9999`, signed `{:+05}` years outside that
//!   range, leap seconds (`frac >= 1_000_000_000`) rendered as second `60`, and fractional
//!   seconds omitted when `0`, 3 digits for whole milliseconds, 6 digits for whole microseconds,
//!   or 9 digits otherwise.

use core::fmt;

use crate::agent_erase::{Agent as EraseAgent, Moment};
use crate::daycount_date::node115_date_from_ce_days;
use crate::Address;

mod tracker;
pub use tracker::{serialize_agent_tracker_msgpack, serialize_agent_tracker_pretty_json};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Minimum year accepted by node #115 `NaiveDate` (`-262_143`).
pub const MIN_YEAR: i32 = -262_143;

/// Maximum year accepted by node #115 `NaiveDate` (`262_142`).
pub const MAX_YEAR: i32 = 262_142;

/// Exclusive upper bound on the packed ordinal/common index `(ymdf >> 3) & 0x3ff`
/// checked at `0x1628be5` (`cmp ebx, 0x2dd`).
pub const MAX_PACKED_OF_EXCLUSIVE: u32 = 0x2dd;

/// Errors returned when constructing timestamps or serializing agent wire payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentWireError {
    /// `PrettyJsonState::current_indent == usize::MAX` when entering a JSON object
    /// (`0x3be9182` / `0x3be99c2`, panicking in `#115` at `serde_json/src/ser.rs:2022:9`).
    IndentOverflow,
    /// Calendar `(year, month, day)` is outside the proleptic Gregorian range
    /// `MIN_YEAR..=MAX_YEAR` or invalid for that month/year.
    InvalidDate {
        /// Proleptic Gregorian year.
        year: i32,
        /// 1-based month (`1..=12`).
        month: u8,
        /// 1-based day of month.
        day: u8,
    },
    /// Time components are outside valid clock / leap-second bounds.
    InvalidTime {
        /// Seconds since midnight (`0..86_400`).
        secs: u32,
        /// Nanoseconds (`0..2_000_000_000`; `>= 1_000_000_000` only on second `59`).
        nanos: u32,
    },
    /// Raw packed `ymdf` word is zero (the `Option::None` niche) or out of `#115` bounds
    /// (`0x1628be5`, panicking in `#115` at `chrono/src/naive/internals.rs:264:27`).
    InvalidPackedDate(u32),
    /// Raw `secs` yields `hour > 99` (`secs >= 360_000`), which causes `0x162a7b6` to return
    /// `fmt::Error` and triggers `#115` panic paths (`0x4592fb9` JSON / `0x41b0f18` MessagePack).
    HourOverflow(u32),
    /// String length exceeds the 32-bit MessagePack `str32` header limit (`u32::MAX`).
    StringTooLong(usize),
    /// A tracker sequence exceeds the MessagePack array32 element count.
    SequenceTooLong(usize),
}

impl fmt::Display for AgentWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::IndentOverflow => f.write_str("pretty JSON indent level overflow"),
            Self::InvalidDate { year, month, day } => {
                write!(f, "invalid proleptic Gregorian date {year}-{month:02}-{day:02}")
            }
            Self::InvalidTime { secs, nanos } => {
                write!(f, "invalid time components secs={secs} nanos={nanos}")
            }
            Self::InvalidPackedDate(ymdf) => {
                write!(f, "invalid packed NaiveDate word 0x{ymdf:08x}")
            }
            Self::HourOverflow(secs) => {
                write!(f, "raw seconds {secs} produces hour > 99")
            }
            Self::SequenceTooLong(len) => {
                write!(f, "MessagePack sequence length {len} exceeds u32::MAX")
            }
            Self::StringTooLong(len) => {
                write!(f, "MessagePack string length {len} exceeds u32::MAX")
            }
        }
    }
}

impl std::error::Error for AgentWireError {}

/// Packed `chrono::NaiveDateTime` (`Time` newtype) matching `#115`'s 12-byte representation
/// (`ymdf: u32`, `secs: u32`, `frac: u32`) with `ymdf == 0` reserved for `Option::None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentTimestamp {
    ymdf: u32,
    secs: u32,
    frac: u32,
}

const fn is_leap_year(year: i32) -> bool {
    let y = year.rem_euclid(400);
    y % 4 == 0 && (y % 100 != 0 || y == 0)
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a proleptic Gregorian `(year, month, day)` to CE days (`0001-01-01 => 1`),
/// matching `node115_date_from_ce_days`.
const fn ymd_to_ce_days(year: i32, month: u8, day: u8) -> i32 {
    let mut ordinal = day as i32;
    let mut m = 1u8;
    while m < month {
        ordinal += days_in_month(year, m) as i32;
        m += 1;
    }
    let y = year - 1;
    let year_days = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400);
    year_days + ordinal
}

/// Decodes `(ordinal, is_common_year)` into 1-based `(month, day)` matching the `OL_TO_MDL`
/// table lookup at `0x46bfcb` in `0x1628bf1..0x1628d7b`.
const fn ordinal_to_month_day(ordinal: u32, is_common: bool) -> Option<(u8, u8)> {
    const COMMON_MONTHS: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    const LEAP_MONTHS: [u32; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

    let max_ord = if is_common { 365 } else { 366 };
    if ordinal == 0 || ordinal > max_ord {
        return None;
    }
    let months = if is_common {
        &COMMON_MONTHS
    } else {
        &LEAP_MONTHS
    };
    let mut rem = ordinal;
    let mut idx = 0usize;
    while idx < 12 {
        if rem <= months[idx] {
            return Some(((idx + 1) as u8, rem as u8));
        }
        rem -= months[idx];
        idx += 1;
    }
    None
}

impl AgentTimestamp {
    /// Builds a validated timestamp from calendar and clock components.
    ///
    /// Leap seconds follow chrono's encoding: `second == 59` with
    /// `1_000_000_000 <= nanos < 2_000_000_000`.
    pub fn from_ymd_hms_nano(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nanos: u32,
    ) -> Result<Self, AgentWireError> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
        {
            return Err(AgentWireError::InvalidDate { year, month, day });
        }
        let secs = (hour as u32)
            .saturating_mul(3600)
            .saturating_add((minute as u32).saturating_mul(60))
            .saturating_add(second as u32);
        if hour >= 24
            || minute >= 60
            || second >= 60
            || nanos >= 2_000_000_000
            || (nanos >= 1_000_000_000 && second != 59)
        {
            return Err(AgentWireError::InvalidTime { secs, nanos });
        }
        let ce_days = ymd_to_ce_days(year, month, day);
        let ymdf = node115_date_from_ce_days(ce_days);
        if ymdf == 0 {
            return Err(AgentWireError::InvalidDate { year, month, day });
        }
        Ok(Self {
            ymdf,
            secs,
            frac: nanos,
        })
    }

    /// Converts an [`agent_erase::Moment`](crate::agent_erase::Moment) into a packed
    /// `AgentTimestamp` using `node115_date_from_ce_days`.
    pub fn from_moment(moment: Moment) -> Self {
        let (day, secs, frac) = moment.parts();
        let ymdf = node115_date_from_ce_days(day);
        debug_assert!(ymdf != 0, "Moment invariants guarantee non-zero packed ymdf");
        Self { ymdf, secs, frac }
    }

    /// Constructs a timestamp from `#115`'s raw 12-byte `(ymdf, secs, frac)` words.
    ///
    /// Rejects `ymdf == 0` (the `Option::None` niche), packed `of >= 0x2dd` or out-of-range
    /// ordinal (`0x1628be5`), and `secs / 3600 > 99` (`0x162a7b6`).
    pub fn from_raw_packed(ymdf: u32, secs: u32, frac: u32) -> Result<Self, AgentWireError> {
        if ymdf == 0 {
            return Err(AgentWireError::InvalidPackedDate(ymdf));
        }
        let of = (ymdf >> 3) & 0x3ff;
        if of >= MAX_PACKED_OF_EXCLUSIVE {
            return Err(AgentWireError::InvalidPackedDate(ymdf));
        }
        let ordinal = of >> 1;
        let is_common = (of & 1) != 0;
        if ordinal_to_month_day(ordinal, is_common).is_none() {
            return Err(AgentWireError::InvalidPackedDate(ymdf));
        }
        let hour = secs / 3600;
        if hour > 99 {
            return Err(AgentWireError::HourOverflow(secs));
        }
        Ok(Self { ymdf, secs, frac })
    }

    /// Returns `#115`'s raw 12-byte `(ymdf, secs, frac)` representation.
    pub const fn raw_packed(self) -> (u32, u32, u32) {
        (self.ymdf, self.secs, self.frac)
    }

    /// Appends `#115`'s ISO-8601 `NaiveDateTime` text (`0x1628bc0` + `'T'` + `0x162a760`)
    /// directly into `out`.
    pub fn format_iso8601(&self, out: &mut Vec<u8>) {
        let year = (self.ymdf as i32) >> 13;
        let of = (self.ymdf >> 3) & 0x3ff;
        let ordinal = of >> 1;
        let is_common = (of & 1) != 0;
        let (month, day) =
            ordinal_to_month_day(ordinal, is_common).expect("validated AgentTimestamp ordinal");

        if (0..10_000).contains(&year) {
            let y = year as u32;
            out.push(b'0' + (y / 1000) as u8);
            out.push(b'0' + ((y / 100) % 10) as u8);
            out.push(b'0' + ((y / 10) % 10) as u8);
            out.push(b'0' + (y % 10) as u8);
        } else {
            // Matches `0x1628cc7..0x1628d00` using format template `0x459860` (`{:+05}`).
            let sign = if year < 0 { b'-' } else { b'+' };
            out.push(sign);
            let abs = year.unsigned_abs();
            let mut digits = [0u8; 10];
            let mut n = 0usize;
            let mut v = abs;
            while v > 0 {
                digits[n] = b'0' + (v % 10) as u8;
                v /= 10;
                n += 1;
            }
            if n == 0 {
                digits[0] = b'0';
                n = 1;
            }
            let min_digits = 4usize;
            for _ in n..min_digits {
                out.push(b'0');
            }
            while n > 0 {
                n -= 1;
                out.push(digits[n]);
            }
        }

        out.push(b'-');
        push_2digits(out, month as u32);
        out.push(b'-');
        push_2digits(out, day as u32);
        out.push(b'T');

        // Matches `0x162a76e..0x162a991` (`NaiveTime::fmt`).
        let hour = self.secs / 3600;
        let mins_total = self.secs / 60;
        let minute = mins_total % 60;
        let leap = u32::from(self.frac >= 1_000_000_000);
        let second = (self.secs % 60) + leap;
        let nano = if leap != 0 {
            self.frac - 1_000_000_000
        } else {
            self.frac
        };

        push_2digits(out, hour);
        out.push(b':');
        push_2digits(out, minute);
        out.push(b':');
        push_2digits(out, second);

        if nano != 0 {
            out.push(b'.');
            if nano % 1_000_000 == 0 {
                push_ndigits(out, nano / 1_000_000, 3);
            } else if nano % 1_000 == 0 {
                push_ndigits(out, nano / 1_000, 6);
            } else {
                push_ndigits(out, nano, 9);
            }
        }
    }

    /// Formats this timestamp as an ISO-8601 `String` matching `#115`.
    pub fn to_iso8601_string(&self) -> String {
        let mut buf = Vec::with_capacity(32);
        self.format_iso8601(&mut buf);
        String::from_utf8(buf).expect("ISO-8601 timestamp bytes are ASCII")
    }
}

fn push_2digits(out: &mut Vec<u8>, value: u32) {
    out.push(b'0' + ((value / 10) % 10) as u8);
    out.push(b'0' + (value % 10) as u8);
}

fn push_ndigits(out: &mut Vec<u8>, value: u32, width: usize) {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    let mut v = value;
    while v > 0 {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    if n == 0 {
        digits[0] = b'0';
        n = 1;
    }
    for _ in n..width {
        out.push(b'0');
    }
    while n > 0 {
        n -= 1;
        out.push(digits[n]);
    }
}

/// Primary agent record (`0x20` bytes in `#115`: `valid_until` at `+0x00`, `address` at `+0x0c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainAgent {
    /// Optional expiration timestamp (serialized as `"v"`, omitted when `None`).
    pub valid_until: Option<AgentTimestamp>,
    /// 20-byte agent address (serialized as lowercase `"0x"` hex under `"a"`).
    pub address: Address,
}

/// Named extra-agent record (`0x38` bytes in `#115`: `name` at `+0x00`, `valid_until` at `+0x18`,
/// `address` at `+0x24`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraAgent {
    /// Agent name (serialized as `"n"`, omitted when empty).
    pub name: String,
    /// Optional expiration timestamp (serialized as `"v"`, omitted when `None`).
    pub valid_until: Option<AgentTimestamp>,
    /// 20-byte agent address (serialized as lowercase `"0x"` hex under `"a"`).
    pub address: Address,
}

impl ExtraAgent {
    /// Decodes an [`agent_erase::Agent`](crate::agent_erase::Agent) whose 12-byte `opaque`
    /// field stores `#115`'s packed `Option<NaiveDateTime>` at row `+0x18..+0x24`.
    pub fn from_erase_agent(agent: &EraseAgent) -> Result<Self, AgentWireError> {
        let ymdf = u32::from_le_bytes([
            agent.opaque[0],
            agent.opaque[1],
            agent.opaque[2],
            agent.opaque[3],
        ]);
        let secs = u32::from_le_bytes([
            agent.opaque[4],
            agent.opaque[5],
            agent.opaque[6],
            agent.opaque[7],
        ]);
        let frac = u32::from_le_bytes([
            agent.opaque[8],
            agent.opaque[9],
            agent.opaque[10],
            agent.opaque[11],
        ]);
        let valid_until = if ymdf == 0 {
            None
        } else {
            Some(AgentTimestamp::from_raw_packed(ymdf, secs, frac)?)
        };
        Ok(Self {
            name: agent.name.clone(),
            valid_until,
            address: agent.address,
        })
    }
}

/// Mutable `serde_json::ser::PrettyFormatter` state matching `#115`'s serializer layout:
/// `indent` (`+0x08/+0x10`), `current_indent` (`+0x18`), and `has_value` (`+0x20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrettyJsonState<'a> {
    /// Indentation bytes repeated per nesting level (default `b"  "`).
    pub indent: &'a [u8],
    /// Current nesting depth (`+0x18`), incremented on `{` and decremented on `}`.
    pub current_indent: usize,
    /// Formatter `has_value` flag (`+0x20`), cleared on `{` and set after each value.
    pub has_value: bool,
}

impl<'a> Default for PrettyJsonState<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PrettyJsonState<'a> {
    /// Default top-level pretty JSON state (`indent = b"  "`, `current_indent = 0`,
    /// `has_value = false`).
    pub const fn new() -> Self {
        Self {
            indent: b"  ",
            current_indent: 0,
            has_value: false,
        }
    }

    /// Open an object, checking indentation before emitting any bytes.
    pub fn begin_json_object(&mut self, out: &mut Vec<u8>) -> Result<(), AgentWireError> {
        self.current_indent = self
            .current_indent
            .checked_add(1)
            .ok_or(AgentWireError::IndentOverflow)?;
        self.has_value = false;
        out.push(b'{');
        Ok(())
    }

    /// Creates a pretty JSON state with explicit `indent` slice and nesting `current_indent`.
    pub const fn with_indent(indent: &'a [u8], current_indent: usize) -> Self {
        Self {
            indent,
            current_indent,
            has_value: false,
        }
    }
}

/// MessagePack struct encoding controlled by serializer flag `[ser + 0x1b]` in `0x3be94c0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsgPackStructMode {
    /// Compact positional array (`[ser + 0x1b] == 0`, fixarray header `0x90 | len`).
    Array,
    /// Named key-value map (`[ser + 0x1b] == 1`, fixmap header `0x80 | len` with `"n"`, `"v"`,
    /// `"a"` keys).
    Map,
}

/// Encodes a 20-byte address as `"0x"` followed by 40 lowercase ASCII hex digits,
/// matching `#115` `0x2eabb50` with `strip_leading_zero = false`.
pub fn encode_hex_address(address: &Address) -> [u8; 42] {
    let mut out = [0u8; 42];
    out[0] = b'0';
    out[1] = b'x';
    for (idx, &byte) in address.iter().enumerate() {
        out[2 + idx * 2] = HEX_LOWER[(byte >> 4) as usize];
        out[2 + idx * 2 + 1] = HEX_LOWER[(byte & 0x0f) as usize];
    }
    out
}

/// Escapes UTF-8 string bytes into JSON string body bytes (without surrounding quotes),
/// matching `#115` `0x46708b0` and the `serde_json` escape table at `0x946dcc` (`0x64e13d8`).
fn write_json_escaped_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let esc: u8 = match b {
            b'"' => b'"',
            b'\\' => b'\\',
            0x08 => b'b',
            0x09 => b't',
            0x0a => b'n',
            0x0c => b'f',
            0x0d => b'r',
            0x00..=0x1f => b'u',
            _ => continue,
        };
        if start < idx {
            out.extend_from_slice(&bytes[start..idx]);
        }
        if esc == b'u' {
            out.extend_from_slice(b"\\u00");
            out.push(HEX_LOWER[(b >> 4) as usize]);
            out.push(HEX_LOWER[(b & 0x0f) as usize]);
        } else {
            out.push(b'\\');
            out.push(esc);
        }
        start = idx + 1;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
}

/// Append a quoted UTF-8 string using the shared #115 escape rules.
pub fn write_json_string(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    write_json_escaped_bytes(out, value.as_bytes());
    out.push(b'"');
}

/// Write one UTF-8 key and the separator. Start each object with `first = true`.
pub fn write_json_key(
    out: &mut Vec<u8>,
    state: &PrettyJsonState<'_>,
    first: &mut bool,
    key: &[u8],
) {
    if *first {
        out.push(b'\n');
        *first = false;
    } else {
        out.extend_from_slice(b",\n");
    }
    if !state.indent.is_empty() {
        for _ in 0..state.current_indent {
            out.extend_from_slice(state.indent);
        }
    }
    out.push(b'"');
    write_json_escaped_bytes(out, key);
    out.push(b'"');
    out.extend_from_slice(b": ");
}

/// Close a nonempty object opened by [`PrettyJsonState::begin_json_object`].
pub fn finish_json_object(out: &mut Vec<u8>, state: &mut PrettyJsonState<'_>) {
    state.current_indent = state
        .current_indent
        .checked_sub(1)
        .expect("closing a JSON object at depth zero");
    out.push(b'\n');
    if !state.indent.is_empty() {
        for _ in 0..state.current_indent {
            out.extend_from_slice(state.indent);
        }
    }
    out.push(b'}');
}

/// Reconstructs node #115 `0x3be9170..0x3be9435`: pretty-JSON serialization of [`MainAgent`].
///
/// Field order is `"v"` (omitted when `valid_until` is `None`) followed by `"a"` (always
/// emitted as a 42-byte lowercase `"0x..."` hex string).
pub fn serialize_main_agent_pretty_json_into(
    agent: &MainAgent,
    state: &mut PrettyJsonState<'_>,
    out: &mut Vec<u8>,
) -> Result<(), AgentWireError> {
    state.begin_json_object(out)?;

    let mut first = true;
    if let Some(valid_until) = agent.valid_until {
        write_json_key(out, state, &mut first, b"v");
        out.push(b'"');
        valid_until.format_iso8601(out);
        out.push(b'"');
        state.has_value = true;
    }

    write_json_key(out, state, &mut first, b"a");
    let hex = encode_hex_address(&agent.address);
    out.push(b'"');
    out.extend_from_slice(&hex);
    out.push(b'"');
    state.has_value = true;

    finish_json_object(out, state);
    Ok(())
}

/// Convenience wrapper for [`serialize_main_agent_pretty_json_into`] at top level
/// (`indent = "  "`, `current_indent = 0`).
pub fn serialize_main_agent_pretty_json(agent: &MainAgent) -> String {
    let mut state = PrettyJsonState::new();
    let mut out = Vec::with_capacity(96);
    serialize_main_agent_pretty_json_into(agent, &mut state, &mut out)
        .expect("top-level indent cannot overflow");
    String::from_utf8(out).expect("MainAgent JSON is valid UTF-8")
}

/// Reconstructs node #115 `0x3be99b0..0x3be9cb5`: pretty-JSON serialization of [`ExtraAgent`].
///
/// Field order is `"n"` (omitted when `name` is empty), `"v"` (omitted when `valid_until` is
/// `None`), and `"a"` (always emitted as a 42-byte lowercase `"0x..."` hex string).
pub fn serialize_extra_agent_pretty_json_into(
    agent: &ExtraAgent,
    state: &mut PrettyJsonState<'_>,
    out: &mut Vec<u8>,
) -> Result<(), AgentWireError> {
    state.begin_json_object(out)?;

    let mut first = true;
    if !agent.name.is_empty() {
        write_json_key(out, state, &mut first, b"n");
        out.push(b'"');
        write_json_escaped_bytes(out, agent.name.as_bytes());
        out.push(b'"');
        state.has_value = true;
    }

    if let Some(valid_until) = agent.valid_until {
        write_json_key(out, state, &mut first, b"v");
        out.push(b'"');
        valid_until.format_iso8601(out);
        out.push(b'"');
        state.has_value = true;
    }

    write_json_key(out, state, &mut first, b"a");
    let hex = encode_hex_address(&agent.address);
    out.push(b'"');
    out.extend_from_slice(&hex);
    out.push(b'"');
    state.has_value = true;

    finish_json_object(out, state);
    Ok(())
}

/// Convenience wrapper for [`serialize_extra_agent_pretty_json_into`] at top level
/// (`indent = "  "`, `current_indent = 0`).
pub fn serialize_extra_agent_pretty_json(agent: &ExtraAgent) -> String {
    let mut state = PrettyJsonState::new();
    let mut out = Vec::with_capacity(128);
    serialize_extra_agent_pretty_json_into(agent, &mut state, &mut out)
        .expect("top-level indent cannot overflow");
    String::from_utf8(out).expect("ExtraAgent JSON is valid UTF-8")
}

/// Writes a MessagePack UTF-8 string matching `#115` `0x41c6610` (`rmp::encode::write_str`).
fn write_msgpack_str(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), AgentWireError> {
    let len = u32::try_from(bytes.len()).map_err(|_| AgentWireError::StringTooLong(bytes.len()))?;
    if len < 32 {
        out.push(0xa0 | (len as u8));
    } else if len < 256 {
        out.push(0xd9);
        out.push(len as u8);
    } else if len < 65_536 {
        out.push(0xda);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xdb);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Appends a MainAgent using the map or compact array layout seen at
/// `0x3be8dd0` and `0x3be8ff0`. An absent expiration contributes no field.
pub fn serialize_main_agent_msgpack_into(
    agent: &MainAgent,
    mode: MsgPackStructMode,
    out: &mut Vec<u8>,
) -> Result<(), AgentWireError> {
    write_agent_msgpack("", agent.valid_until, &agent.address, mode, out)
}

/// Encodes a MainAgent in a new MessagePack buffer.
pub fn serialize_main_agent_msgpack(agent: &MainAgent, mode: MsgPackStructMode) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    serialize_main_agent_msgpack_into(agent, mode, &mut out)
        .expect("MainAgent address and timestamp have bounded lengths");
    out
}

/// Reconstructs node #115 `0x3be94c0..0x3be97c3`: MessagePack struct-map / struct-array
/// serialization of [`ExtraAgent`].
///
/// Field count is `1 + usize::from(!agent.name.is_empty()) + usize::from(agent.valid_until.is_some())`,
/// emitted as fixmap (`0x81..=0x83`) when `mode == MsgPackStructMode::Map` (`[ser + 0x1b] == 1`)
/// or fixarray (`0x91..=0x93`) when `mode == MsgPackStructMode::Array` (`[ser + 0x1b] == 0`).
pub fn serialize_extra_agent_msgpack_into(
    agent: &ExtraAgent,
    mode: MsgPackStructMode,
    out: &mut Vec<u8>,
) -> Result<(), AgentWireError> {
    write_agent_msgpack(&agent.name, agent.valid_until, &agent.address, mode, out)
}

fn write_agent_msgpack(
    name: &str,
    valid_until: Option<AgentTimestamp>,
    address: &Address,
    mode: MsgPackStructMode,
    out: &mut Vec<u8>,
) -> Result<(), AgentWireError> {
    let has_name = !name.is_empty();
    let has_valid_until = valid_until.is_some();
    let field_count = 1u8 + u8::from(has_name) + u8::from(has_valid_until);
    let is_map = mode == MsgPackStructMode::Map;

    out.push(if is_map {
        0x80 | field_count
    } else {
        0x90 | field_count
    });

    if has_name {
        if is_map {
            out.extend_from_slice(&[0xa1, b'n']);
        }
        write_msgpack_str(out, name.as_bytes())?;
    }

    if let Some(valid_until) = valid_until {
        if is_map {
            out.extend_from_slice(&[0xa1, b'v']);
        }
        let mut ts = Vec::with_capacity(32);
        valid_until.format_iso8601(&mut ts);
        write_msgpack_str(out, &ts)?;
    }

    if is_map {
        out.extend_from_slice(&[0xa1, b'a']);
    }
    let hex = encode_hex_address(address);
    write_msgpack_str(out, &hex)?;
    Ok(())
}

/// Convenience wrapper for [`serialize_extra_agent_msgpack_into`].
pub fn serialize_extra_agent_msgpack(agent: &ExtraAgent, mode: MsgPackStructMode) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    serialize_extra_agent_msgpack_into(agent, mode, &mut out)
        .expect("in-memory ExtraAgent name fits in u32");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_roundtrip_and_errors() {
        let ts = AgentTimestamp::from_ymd_hms_nano(2025, 1, 2, 3, 4, 5, 123_000_000).unwrap();
        assert_eq!(ts.to_iso8601_string(), "2025-01-02T03:04:05.123");

        let main = MainAgent {
            valid_until: Some(ts),
            address: [0xab; 20],
        };
        assert_eq!(
            serialize_main_agent_pretty_json(&main),
            "{\n  \"v\": \"2025-01-02T03:04:05.123\",\n  \"a\": \"0xabababababababababababababababababababab\"\n}"
        );

        let mut overflow = PrettyJsonState::with_indent(b"  ", usize::MAX);
        let mut buf = Vec::new();
        assert_eq!(
            serialize_main_agent_pretty_json_into(&main, &mut overflow, &mut buf),
            Err(AgentWireError::IndentOverflow)
        );
        assert!(buf.is_empty());

        assert!(matches!(
            AgentTimestamp::from_raw_packed(0, 0, 0),
            Err(AgentWireError::InvalidPackedDate(0))
        ));
        assert!(matches!(
            AgentTimestamp::from_raw_packed(0x2dd << 3, 0, 0),
            Err(AgentWireError::InvalidPackedDate(_))
        ));
        assert!(matches!(
            AgentTimestamp::from_raw_packed(ts.raw_packed().0, 360_000, 0),
            Err(AgentWireError::HourOverflow(360_000))
        ));

        let m = Moment::new(739_253, 11_045, 123_000_000).unwrap();
        assert_eq!(AgentTimestamp::from_moment(m), ts);
    }
}
