use super::*;
use serde::Serialize;
/// Payloads with a separate writer: size and alignment only.
pub struct W<const N: usize>(pub [u64; N]);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
/// A point in time writes itself as text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InnerTime(pub [u32; 3]);
impl std::fmt::Display for InnerTime {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}:{}:{}", self.0[0], self.0[1], self.0[2]) }
}
impl Serialize for InnerTime {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&&self) }
}
/// Derived integer newtypes: their writers are separate functions.
#[derive(Serialize, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct N64(pub u64);
/// A wide record. Many of them make this module a large codegen unit of its own, as the node's modules are.
pub struct Wide<const K: usize>(pub [u64; 32]);
macro_rules! fields { ($m:ident $s:ident $($i:literal)*) => { $( $m.serialize_entry(stringify!($i), &$s.0[($i * K) % 32])?; )* } }
impl<const K: usize> Serialize for Wide<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        fields!(m self 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
        m.end()
    }
}
/// Further integer newtypes: number writers with several users in one module stay separate functions.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct M64(pub u64);
static CHARS: &[u8] = b"0123456789abcdef";
fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first_nibble = bytes[0] >> 4;
    if first_nibble != 0 || !skip_leading_zero {
        v[idx] = CHARS[first_nibble as usize];
        idx += 1;
    }
    v[idx] = CHARS[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &byte in bytes.iter().skip(1) {
        v[idx] = CHARS[(byte >> 4) as usize];
        v[idx + 1] = CHARS[(byte & 0xf) as usize];
        idx += 2;
    }
    // SAFETY: every written byte is ASCII.
    unsafe { core::str::from_utf8_unchecked(&v[0..idx]) }
}
#[inline(never)]
pub fn serialize_raw<S: Serializer>(slice: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() { s.serialize_str("0x") } else { s.serialize_str(to_hex_raw(slice, bytes, false)) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Addr(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
impl Serialize for Addr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 42], &self.0, s) }
}
impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 66], &self.0, s) }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K64(pub u64);
impl Serialize for K64 { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) } }
pub struct NameC(pub String);
impl Serialize for NameC { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) } }
/// Thirty-two single bytes, written as a tuple.
pub type Bytes32 = [u8; 32];
/// Skip condition of optional fields.
pub fn is_default<T: Default + PartialEq>(x: &T) -> bool { *x == T::default() }
#[derive(Clone, Copy, Default, PartialEq)]
pub struct Units(pub usize);
impl Serialize for Units { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) } }
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Stamp(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Millis(pub u64);
/// Decimal text of a price or a size: a writer of its own.
#[derive(Clone, Copy, Default, PartialEq)]
pub struct Amount(pub u64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(super::order::decimal(self.0).as_str()) }
}
#[derive(Clone, Copy)]
pub enum BookSide { Bid, Ask }
impl Serialize for BookSide {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(match self { Self::Bid => "B", Self::Ask => "A" }) }
}
/// Stand-ins with writers of their own: size and alignment only.
pub struct Condition(pub u64, pub [u64; 2]);
impl Serialize for Condition { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.1.as_slice().serialize(s) } }
pub enum Distance { Percent(u64), Price(u64) }
impl Serialize for Distance { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { if matches!(self, Self::Percent(0)) { return Err(serde::ser::Error::custom("no distance")); } (match self { Self::Percent(v) => [0, *v], Self::Price(v) => [1, *v] }).as_slice().serialize(s) } }
/// An order with the trigger that activates it.
#[derive(Serialize)]
pub struct TriggeredT { #[serde(rename = "c")] pub order: super::small::OrderRest, #[serde(rename = "t")] pub trigger: Condition }
static DIGITS: &[u8] = b"0123456789abcdef";
fn hex_text<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first_nibble = bytes[0] >> 4;
    if first_nibble != 0 || !skip_leading_zero {
        v[idx] = DIGITS[first_nibble as usize];
        idx += 1;
    }
    v[idx] = DIGITS[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &byte in bytes.iter().skip(1) {
        v[idx] = DIGITS[(byte >> 4) as usize];
        v[idx + 1] = DIGITS[(byte & 0xf) as usize];
        idx += 2;
    }
    // SAFETY: every written byte is ASCII.
    unsafe { core::str::from_utf8_unchecked(&v[0..idx]) }
}
#[inline(never)]
pub fn write_hex<S: Serializer>(slice: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() { s.serialize_str("0x") } else { s.serialize_str(hex_text(slice, bytes, false)) }
}
/// Votes of a round.
#[derive(Serialize)]
pub struct RoundVotes { pub profiles: Vec<W<4>>, pub qc_round: u64 }
#[derive(Serialize)]
pub struct RoundVotesN { pub profiles: Vec<W<4>>, pub qc_round: N64 }
/// An order that follows the price at a distance.
#[derive(Serialize)]
pub struct TrailTD {
    #[serde(rename = "a", skip_serializing_if = "super::small::is_default")] pub activation: Option<std::num::NonZeroU64>,
    #[serde(rename = "b", skip_serializing_if = "super::small::is_default")] pub best: Option<std::num::NonZeroU64>,
    #[serde(rename = "c")] pub order: super::small::OrderRest, #[serde(rename = "r")] pub distance: Distance,
}
