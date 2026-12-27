//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x50b4120..0x50b423b` (`283 B`, FDE index `99347`, `LSDA = None`).
//!
//! Reconstructs the JSON (`serde_json`) flattened-map serializer for the
//! EVM log reference record (`#[serde(flatten)]` header + `"topics"` + `"data"`)
//! writing into a borrowed `Vec<u8>`. All crate, type, field, and function names
//! are clean-room descriptive placeholders grounded in observed layouts, wire
//! bytes (`0x7b`/`0x7d`), `.rodata` string keys (`"topics"`, `"data"`), panic
//! witness (`z_vendor/serde_json/src/ser.rs:678:42`), and call edges, not
//! recovered private identifiers.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroUsize;

#[derive(Debug, PartialEq, Eq)]
pub struct JsonError(pub NonZeroUsize);

pub struct JsonSerializer<'a> {
    pub writer: &'a mut Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapState {
    Empty = 0,
    First = 1,
    Rest = 2,
}

pub enum Compound<'a, 'b> {
    Map {
        ser: &'a mut JsonSerializer<'b>,
        state: MapState,
    },
    RawValue {
        ser: &'a mut JsonSerializer<'b>,
    },
}

pub struct LogHeader(pub [u64; 3]);

#[repr(C)]
pub struct LogBody {
    pub topics: [u64; 3],
    pub data: [u64; 3],
}

#[repr(C)]
pub struct LogRef<'a> {
    pub header: &'a LogHeader,
    pub body: &'a LogBody,
}

const _: () = {
    assert!(core::mem::size_of::<Result<(), JsonError>>() == 8);
    assert!(core::mem::size_of::<Compound<'static, 'static>>() == 16);
    assert!(core::mem::size_of::<LogRef<'static>>() == 16);
    assert!(core::mem::size_of::<LogBody>() == 48);
};

/// Stand-in for `0x5083220` (`node115-dcopy-5083220`).
#[inline(never)]
fn serialize_header_flat(
    compound: &mut Compound<'_, '_>,
    header: &LogHeader,
) -> Result<(), JsonError> {
    black_box((compound, header));
    black_box(Ok(()))
}

/// Stand-in for `0x5074410` (`node115-w20-serde-json-b-5074410`).
#[inline(never)]
fn serialize_topics_entry(
    compound: &mut Compound<'_, '_>,
    key: &str,
    topics: &[u64; 3],
) -> Result<(), JsonError> {
    black_box((compound, key, topics));
    black_box(Ok(()))
}

/// Stand-in for `0x507a4c0` (`node115-evm-compact-block-507a4c0`).
#[inline(never)]
fn serialize_data_entry(compound: &mut Compound<'_, '_>, key: &str, data: &[u64; 3]) {
    black_box((compound, key, data));
}

#[inline]
fn begin_map<'a, 'b>(ser: &'a mut JsonSerializer<'b>) -> Result<Compound<'a, 'b>, JsonError> {
    ser.writer.extend(core::iter::once(b'{'));
    Ok(Compound::Map {
        ser,
        state: MapState::First,
    })
}

#[inline]
fn end_map(compound: Compound<'_, '_>) -> Result<(), JsonError> {
    match compound {
        Compound::Map { ser, state } => match state {
            MapState::Empty => Ok(()),
            MapState::First | MapState::Rest => {
                ser.writer.extend(core::iter::once(b'}'));
                Ok(())
            }
        },
        Compound::RawValue { .. } => unreachable!(),
    }
}

#[inline(never)]
pub fn serialize_log_json(
    log: &LogRef<'_>,
    ser: &mut JsonSerializer<'_>,
) -> Result<(), JsonError> {
    let mut map = begin_map(ser)?;
    serialize_header_flat(&mut map, log.header)?;
    serialize_topics_entry(&mut map, "topics", &log.body.topics)?;
    serialize_data_entry(&mut map, "data", &log.body.data);
    end_map(map)
}

fn main() {
    let mut buf = black_box(Vec::<u8>::new());
    let mut ser = JsonSerializer { writer: &mut buf };
    let header = black_box(LogHeader([0, 2, 3]));
    let body = black_box(LogBody {
        topics: [6, 5, 6],
        data: [4, 8, 9],
    });
    let lr = LogRef {
        header: &header,
        body: &body,
    };
    let f: fn(&LogRef<'_>, &mut JsonSerializer<'_>) -> Result<(), JsonError> =
        black_box(serialize_log_json);
    let _ = black_box(f(&lr, &mut ser));
    let mut m = Compound::Map {
        ser: &mut ser,
        state: MapState::First,
    };
    let _ = black_box(serialize_topics_entry(&mut m, black_box("a"), &body.topics));
    serialize_data_entry(&mut m, black_box("b"), &body.data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn layout_and_field_offsets_match_binary() {
        assert_eq!(offset_of!(LogRef<'static>, header), 0x00);
        assert_eq!(offset_of!(LogRef<'static>, body), 0x08);
        assert_eq!(offset_of!(LogBody, topics), 0x00);
        assert_eq!(offset_of!(LogBody, data), 0x18);
        assert_eq!(size_of::<Result<(), JsonError>>(), 8);
        assert_eq!(size_of::<Compound<'static, 'static>>(), 16);
    }

    #[test]
    fn serialize_log_json_emits_braces_in_non_empty_state() {
        let mut buf = Vec::new();
        let mut ser = JsonSerializer { writer: &mut buf };
        let header = LogHeader([1, 2, 3]);
        let body = LogBody {
            topics: [4, 5, 6],
            data: [7, 8, 9],
        };
        let lr = LogRef {
            header: &header,
            body: &body,
        };
        assert_eq!(serialize_log_json(&lr, &mut ser), Ok(()));
        assert_eq!(buf, b"{}");
    }

    #[test]
    fn end_map_empty_state_skips_closing_brace() {
        let mut buf = Vec::new();
        let mut ser = JsonSerializer { writer: &mut buf };
        let map = Compound::Map {
            ser: &mut ser,
            state: MapState::Empty,
        };
        assert_eq!(end_map(map), Ok(()));
        assert!(buf.is_empty());
    }

    #[test]
    fn end_map_rest_state_appends_closing_brace() {
        let mut buf = b"{\"a\":1".to_vec();
        let mut ser = JsonSerializer { writer: &mut buf };
        let map = Compound::Map {
            ser: &mut ser,
            state: MapState::Rest,
        };
        assert_eq!(end_map(map), Ok(()));
        assert_eq!(buf, b"{\"a\":1}");
    }

    #[test]
    #[should_panic(expected = "internal error: entered unreachable code")]
    fn end_map_raw_value_panics_unreachable() {
        let mut buf = Vec::new();
        let mut ser = JsonSerializer { writer: &mut buf };
        let raw = Compound::RawValue { ser: &mut ser };
        let _ = end_map(raw);
    }
}
