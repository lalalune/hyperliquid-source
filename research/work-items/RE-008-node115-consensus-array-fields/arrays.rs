//! RE-008. Array and pair field comparisons, Linux x86-64 node #115.
#![forbid(unsafe_code)]

use serde::{ser::SerializeMap, Serialize, Serializer};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};

type Sink<'a> = &'a mut Vec<u8>;
type Pretty<'a> = Compound<'a, Sink<'a>, PrettyFormatter<'a>>;
type Compact<'a> = Compound<'a, Sink<'a>, CompactFormatter>;

pub fn append(values: &mut Vec<u64>, more: &[u64]) {
    values.extend_from_slice(more)
}

pub fn hex_label(
    serializer: &mut serde_json::Serializer<Sink<'_>>,
    value: u64,
) -> serde_json::Result<()> {
    serializer.collect_str(&format_args!("0x{value:x}"))
}

// Only the 96-byte payload extent and the call are observed.
// This test serializer gives the outer sequence a distinct inner callee.
pub struct Item(pub [u64; 12]);
impl Serialize for Item {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(s)
    }
}
pub fn pretty_24(s: &mut Pretty<'_>, k: &'static str, a: &[u8; 24]) -> serde_json::Result<()> {
    s.serialize_entry(k, a)
}
pub fn pretty_bytes(
    map: &mut Pretty<'_>,
    key: &'static str,
    value: &[u8; 32],
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
pub fn compact_bytes(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &[u8; 32],
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
pub fn pretty_pairs(
    map: &mut Pretty<'_>,
    key: &'static str,
    value: &Vec<(u64, Item)>,
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
type Json<'a> = serde_json::Serializer<Sink<'a>, PrettyFormatter<'a>>;
pub fn pretty_label(s: &mut Json<'_>, n: u64) -> serde_json::Result<()> {
    s.collect_str(&format_args!("0x{n:x}"))
}
pub fn pretty_name(s: &mut Json<'_>, n: &str) -> serde_json::Result<()> {
    s.serialize_str(n)
}

pub fn compact_item(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &Item,
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}

// Display formatting is a test payload. Only the two borrows, the outer
// field writer and its call to collect_str are under comparison.
pub struct Displayed(pub u64);
impl std::fmt::Display for Displayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}
impl Serialize for Displayed {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&&self)
    }
}
pub fn field_display(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &Displayed,
) -> serde_json::Result<()> {
    map.serialize_key(key)?;
    map.serialize_value(&value)
}
