#![forbid(unsafe_code)]
use serde_core::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque};

pub enum Kind {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}
impl Serialize for Kind {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Kind::DateTime => s.serialize_unit_variant("Kind", 0, "dateTime"),
            Kind::Date => s.serialize_unit_variant("Kind", 1, "date"),
            Kind::String => s.serialize_unit_variant("Kind", 2, "string"),
            Kind::ShortString => s.serialize_unit_variant("Kind", 3, "shortString"),
            Kind::HlPerp => s.serialize_unit_variant("Kind", 4, "hlPerp"),
            Kind::UInt => s.serialize_unit_variant("Kind", 5, "uInt"),
            Kind::UDecimal => s.serialize_unit_variant("Kind", 6, "uDecimal"),
        }
    }
}
pub enum Rows<'a> {
    Tree(btree_map::Iter<'a, String, Kind>),
    Ring(vec_deque::Iter<'a, (String, Kind)>),
}
#[inline(never)]
fn advance<'a>(it: &mut btree_map::Iter<'a, String, Kind>) -> Option<(&'a String, &'a Kind)> {
    it.next()
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a String, &'a Kind);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => advance(t),
            Self::Ring(r) => r.next().map(|row| (&row.0, &row.1)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(t) => t.size_hint(),
            Self::Ring(r) => r.size_hint(),
        }
    }
}
pub fn write(
    out: &mut serde_json::Serializer<&mut Vec<u8>>,
    rows: Rows<'_>,
) -> serde_json::Result<()> {
    out.collect_seq(rows)
}
pub fn display(out: &mut serde_json::Serializer<&mut Vec<u8>>, v: &str) -> serde_json::Result<()> {
    out.collect_str(v)
}
pub fn second(out: &mut serde_json::Serializer<&mut Vec<u8>>, rows: Rows<'_>) -> bool {
    out.collect_seq(rows).is_ok()
}
pub fn capacity(out: &mut Vec<u64>, n: usize) {
    out.reserve(n)
}
