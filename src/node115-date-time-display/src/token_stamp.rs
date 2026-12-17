#![no_std]
use core::fmt;
use serde_core::de::{Deserializer, Error, Visitor};
use serde_json::de::StrRead;

/// Packed date, seconds since midnight, and nanoseconds on Linux x86-64.
#[derive(Debug, PartialEq, Eq)]
#[repr(C, align(4))]
pub struct Timestamp(pub [u8; 12]);

struct ReadTimestamp;

impl<'de> Visitor<'de> for ReadTimestamp {
    type Value = Timestamp;

    fn expecting(&self, writer: &mut fmt::Formatter<'_>) -> fmt::Result {
        expected_stamp::expected().fmt(writer)
    }

    #[inline(never)]
    fn visit_str<E: Error>(self, value: &str) -> Result<Timestamp, E> {
        fixed_items::parse(value)
            .map(Timestamp)
            .map_err(|kind| E::custom(parse_message::Kind::ALL[kind as usize].message()))
    }
}

/// Read one timestamp from an existing JSON stream, leaving the delimiter
/// to the enclosing parser. The reader owns syntax errors and their positions.
#[unsafe(no_mangle)]
pub fn foundation_stamp_token<'de>(
    reader: &mut serde_json::Deserializer<StrRead<'de>>,
) -> Result<Timestamp, serde_json::Error> {
    reader.deserialize_str(ReadTimestamp)
}

/// Allow the same reader to consume a field through Serde map or sequence access.
impl<'de> serde_core::Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        reader.deserialize_str(ReadTimestamp)
    }
}
