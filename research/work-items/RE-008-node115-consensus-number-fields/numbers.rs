//! RE-008. JSON field writers reached from the #115 consensus snapshot.
#![forbid(unsafe_code)]

use serde::{ser::SerializeMap, Serializer};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};

type Sink<'a> = &'a mut Vec<u8>;
type Pretty<'a> = Compound<'a, Sink<'a>, PrettyFormatter<'a>>;
type Compact<'a> = Compound<'a, Sink<'a>, CompactFormatter>;

pub fn pretty_number(
    map: &mut Pretty<'_>,
    key: &'static str,
    value: &u64,
) -> serde_json::Result<()> {
    map.serialize_key(key)?;
    map.serialize_value(&value)
}

pub fn compact_number(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &u64,
) -> serde_json::Result<()> {
    map.serialize_key(key)?;
    map.serialize_value(&value)
}

// These additional callers keep reserve, string escaping and key processing
// shared in the comparison build. Their addresses are not inferred here.
pub fn append(values: &mut Vec<u64>, more: &[u64]) {
    values.extend_from_slice(more)
}

pub fn hex_label(
    serializer: &mut serde_json::Serializer<Sink<'_>>,
    value: u64,
) -> serde_json::Result<()> {
    serializer.collect_str(&format_args!("0x{value:x}"))
}

pub fn direct_number(
    map: &mut Pretty<'_>,
    key: &'static str,
    value: &u64,
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
