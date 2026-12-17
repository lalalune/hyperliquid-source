//! RE-008. Fixed-width hexadecimal fields in the compact JSON serializer.
#![forbid(unsafe_code)]
use serde::ser::SerializeMap;
use serde_json::ser::{CompactFormatter, Compound};

// Keep the same buffer and string operations in this comparison crate.
pub mod numbers;

pub struct Bytes20(pub [u8; 20]);
pub struct Bytes32(pub [u8; 32]);
impl_serde::impl_fixed_hash_serde!(Bytes20, 20);
impl_serde::impl_fixed_hash_serde!(Bytes32, 32);

type Compact<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

pub fn field20(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &Bytes20,
) -> serde_json::Result<()> {
    map.serialize_key(key)?;
    map.serialize_value(&value)
}

pub fn optional32(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &Option<Bytes32>,
) -> serde_json::Result<()> {
    map.serialize_key(key)?;
    map.serialize_value(&value)
}
