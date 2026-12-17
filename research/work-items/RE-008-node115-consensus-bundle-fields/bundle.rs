//! RE-008. JSON field writers reached from the #115 consensus snapshot.
#![forbid(unsafe_code)]

use serde::{ser::SerializeMap, Serializer};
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

use serde::{ser::SerializeStruct, Serialize};
/// Only the stride and the out-of-line call are under comparison.
/// The array writer below is a test double for both opaque payloads.
pub struct Tx(pub [u64; 45]);
impl Serialize for Tx {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(s)
    }
}
pub struct Digest(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
pub struct Address(pub [u8; 20]);
impl_serde::impl_fixed_hash_serde!(Digest, 32);
impl_serde::impl_fixed_hash_serde!(Address, 20);
pub struct Payload {
    pub signed_actions: Vec<Tx>,
    pub broadcaster_nonce: u64,
    pub broadcaster: Address,
}
impl Serialize for Payload {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("BroadcasterBundle", 3)?;
        out.serialize_field("signed_actions", &self.signed_actions)?;
        out.serialize_field("broadcaster", &self.broadcaster)?;
        out.serialize_field("broadcaster_nonce", &self.broadcaster_nonce)?;
        out.end()
    }
}

use std::sync::Arc;
/// Arc models the observed single pointer and 16-byte payload displacement.
pub struct Shared(pub Arc<Payload>);
impl Serialize for Shared {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(s)
    }
}
pub fn signed_action_bundles(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &Vec<(Digest, Shared)>,
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
pub fn pretty_decimal(
    map: &mut Pretty<'_>,
    key: &'static str,
    value: &u64,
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

pub fn votes(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &Option<std::collections::BTreeSet<Address>>,
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}

pub struct Float(pub f64);
impl Serialize for Float {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_f64(self.0)
    }
}
pub fn field_adu(map: &mut Pretty<'_>, value: &Float) -> serde_json::Result<()> {
    map.serialize_field("adu", value)
}

#[inline(never)]
pub fn quorum_reached(
    map: &mut Compact<'_>,
    key: &'static str,
    value: &bool,
) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
#[inline(never)]
pub fn action(map: &mut Compact<'_>, key: &'static str, value: &Tx) -> serde_json::Result<()> {
    map.serialize_entry(key, value)
}
