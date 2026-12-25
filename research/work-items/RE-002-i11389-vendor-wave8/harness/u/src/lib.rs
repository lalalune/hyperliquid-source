#![forbid(unsafe_code)]
use serde::de::{Deserialize, Deserializer, Unexpected, Visitor};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::fmt;
use std::hint::black_box;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FourByte(pub u32);

struct FourByteVisitor;
impl<'de> Visitor<'de> for FourByteVisitor {
    type Value = FourByte;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a four-byte value")
    }

    #[inline(never)]
    fn visit_u8<E: serde::de::Error>(self, v: u8) -> Result<Self::Value, E> {
        if black_box(false) {
            Ok(FourByte(v as u32))
        } else {
            Err(E::invalid_type(Unexpected::Unsigned(v as u64), &self))
        }
    }

    #[inline(never)]
    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(FourByte(v.len() as u32))
    }
}

impl<'de> Deserialize<'de> for FourByte {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_str(FourByteVisitor)
    }
}

#[inline(never)]
pub fn insert_vacant_1(m: &mut BTreeMap<FourByte, ()>, k: FourByte) {
    if let Entry::Vacant(e) = m.entry(k) {
        let _ = black_box(e.insert_entry(()));
    }
}

#[inline(never)]
pub fn insert_vacant_2(m: &mut BTreeMap<FourByte, ()>, k: FourByte) {
    if let Entry::Vacant(e) = m.entry(k) {
        let _ = black_box(e.insert_entry(()));
    }
}

#[inline(never)]
pub fn insert_vacant_3(m: &mut BTreeMap<FourByte, ()>, k: FourByte) {
    if let Entry::Vacant(e) = m.entry(k) {
        let _ = black_box(e.insert_entry(()));
    }
}

#[inline(never)]
pub fn insert_vacant_4(m: &mut BTreeMap<FourByte, ()>, k: FourByte) {
    if let Entry::Vacant(e) = m.entry(k) {
        let _ = black_box(e.insert_entry(()));
    }
}

#[inline(never)]
pub fn insert_vacant_5(m: &mut BTreeMap<FourByte, ()>, k: FourByte) {
    if let Entry::Vacant(e) = m.entry(k) {
        let _ = black_box(e.insert_entry(()));
    }
}

#[inline(never)]
pub fn insert_vacant_6(m: &mut BTreeMap<FourByte, ()>, k: FourByte) {
    if let Entry::Vacant(e) = m.entry(k) {
        let _ = black_box(e.insert_entry(()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error as ValErr, StrDeserializer};

    #[test]
    fn four_byte_size_and_deserialize() {
        assert_eq!(std::mem::size_of::<FourByte>(), 4);
        assert_eq!(std::mem::align_of::<FourByte>(), 4);
        let d: StrDeserializer<'_, ValErr> = StrDeserializer::new("hello");
        assert_eq!(FourByte::deserialize(d).unwrap(), FourByte(5));
    }

    #[test]
    fn insert_vacant_helpers_insert_unique_keys() {
        let mut m = BTreeMap::new();
        insert_vacant_1(&mut m, FourByte(10));
        insert_vacant_2(&mut m, FourByte(20));
        insert_vacant_3(&mut m, FourByte(10));
        assert_eq!(m.len(), 2);
        assert!(m.contains_key(&FourByte(10)));
        assert!(m.contains_key(&FourByte(20)));
    }
}
