//! RE-008, node #115. Only the outer tags and the measured field accesses
//! are under comparison. The two opaque payloads have test serializers.
#![forbid(unsafe_code)]

use serde::{Serialize, Serializer};
use serde_json::ser::PrettyFormatter;

pub struct Bytes32(pub [u8; 32]);
pub struct Bytes20(pub [u8; 20]);
impl_serde::impl_fixed_hash_serde!(Bytes32, 32);
impl_serde::impl_fixed_hash_serde!(Bytes20, 20);

pub enum Choice<T> {
    Q(T),
    N,
}

impl<T: Serialize> Serialize for Choice<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::N => out.serialize_unit_variant("Choice", 1, "N"),
            Self::Q(value) => out.serialize_newtype_variant("Choice", 0, "Q", value),
        }
    }
}

// The serializer for this value receives a pointer eight bytes past the tag.
pub struct Aligned(pub [u64; 11]);
impl Serialize for Aligned {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(out)
    }
}

// The payload is forwarded at offset zero and N is tested as a u32 equal
// to 134. Model just the two endpoints of the inhabited range. The actual
// inner cases are outside this comparison.
#[repr(u32)]
pub enum Endpoint {
    Low = 0,
    High = 133,
}
#[repr(C)]
pub struct Embedded {
    pub tag: Endpoint,
    pub data: [u64; 11],
}
impl Serialize for Embedded {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        self.data.as_slice().serialize(out)
    }
}

type Json<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
pub fn choice_digest(c: &Choice<Bytes32>, q: &mut Json<'_>) -> serde_json::Result<()> {
    c.serialize(q)
}
pub fn choice_unit(c: &Choice<()>, q: &mut Json<'_>) -> serde_json::Result<()> {
    c.serialize(q)
}
pub fn choice_data(c: &Choice<Aligned>, q: &mut Json<'_>) -> serde_json::Result<()> {
    c.serialize(q)
}
pub fn choice_niche(c: &Choice<Embedded>, q: &mut Json<'_>) -> serde_json::Result<()> {
    c.serialize(q)
}

// Additional users of the shared string and raw hex code in this build.
pub fn label(q: &mut Json<'_>, n: u64) -> serde_json::Result<()> {
    q.collect_str(&format_args!("0x{n:x}"))
}
pub fn other(d: &Bytes20, q: &mut Json<'_>) -> serde_json::Result<()> {
    d.serialize(q)
}
