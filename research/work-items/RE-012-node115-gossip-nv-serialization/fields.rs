//! Comparison adapter for the field specializations reached from the NV writer.
#![forbid(unsafe_code)]
#[path = "../RE-008-node115-consensus-number-fields/numbers.rs"]
pub mod numbers;
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::ser::{CompactFormatter, Compound};

type Map<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

pub struct Hash(pub [u8; 32]);
pub struct Address(pub [u8; 20]);
impl_serde::impl_fixed_hash_serde!(Hash, 32);
impl_serde::impl_fixed_hash_serde!(Address, 20);

pub struct Integer(pub [u64; 4]);
impl Serialize for Integer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 66];
        let mut bytes = [0u8; 32];
        for (i, buf) in bytes.chunks_exact_mut(8).enumerate() {
            let word = self.0[3 - i];
            buf.copy_from_slice(&word.to_be_bytes());
        }
        impl_serde::serialize::serialize_uint(&mut text, &bytes, s)
    }
}
// The opaque 360-byte element only models the stride and out-of-line call.
pub struct Action(pub [u64; 45]);
impl Serialize for Action {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(s)
    }
}

pub fn hash(m: &mut Map<'_>, key: &'static str, value: &Hash) -> serde_json::Result<()> {
    m.serialize_entry(key, value)
}
pub fn vault(
    m: &mut Map<'_>,
    key: &'static str,
    value: &Option<Address>,
) -> serde_json::Result<()> {
    m.serialize_entry(key, value)
}
pub fn number(m: &mut Map<'_>, key: &'static str, value: &Integer) -> serde_json::Result<()> {
    m.serialize_entry(key, value)
}
pub fn actions(m: &mut Map<'_>, key: &'static str, value: &&[Action]) -> serde_json::Result<()> {
    m.serialize_entry(key, value)
}
pub fn expiry(m: &mut Map<'_>, key: &'static str, value: &Option<u64>) -> serde_json::Result<()> {
    m.serialize_entry(key, value)
}
