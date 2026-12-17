//! RE-002 probe (MIT) for node #115: serde_json PrettyFormatter collect_seq over the
//! (&key, &value) pairs of a compact-ring or B-tree map, and over Vec rows.
//! Types with numeric names are layout stand-ins; they do not name the original payloads.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};

// Hex writer: to_hex_raw and serialize_raw follow impl-serde 0.4.0 (MIT/Apache-2.0, Parity
// Technologies). The node keeps serialize_raw out of line with to_hex_raw inlined into it.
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
/// 20-byte (address) and 32-byte (hash) keys, written as 0x hex.
pub struct A20(pub [u8; 20]);
pub struct A32(pub [u8; 32]);
impl Serialize for A20 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 42], &self.0, s) }
}
impl Serialize for A32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 66], &self.0, s) }
}
/// Derived integer newtypes.
#[derive(Serialize)]
pub struct N64(pub u64);
#[derive(Serialize)]
pub struct I64(pub i64);
#[derive(Serialize)]
pub struct N32(pub u32);

/// Out-of-line payloads: size and alignment only.
pub struct W<const N: usize>(pub [u64; N]);
pub struct D<const N: usize>(pub [u32; N]);
/// Out-of-line payload whose None niche is the capacity of its first field.
pub struct Y(pub String, pub u64);
/// Out-of-line one-byte payload.
pub struct E(pub u8);
impl<const N: usize> Serialize for W<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
impl<const N: usize> Serialize for D<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.as_slice().serialize(s) }
}
impl Serialize for E {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.serialize(s) }
}
impl Serialize for Y {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { (&self.0, &self.1).serialize(s) }
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self { Self::Small(d) => Iter::Small(d.iter()), Self::Large(t) => Iter::Large(t.iter()) }
    }
}
// The node calls btree_map::Iter::next out of line. The wrapper stands in for that inlining decision.
#[inline(never)]
fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { t.next() }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(d) => d.next().map(|(k, v)| (k, v)), Self::Large(t) => tree_next(t) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(d) => d.size_hint(), Self::Large(t) => t.size_hint() }
    }
}

type Pretty<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
type Compact<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>>;
// The compact writers are not compared. They give the itoa and string helpers the second set of
// callers without which LLVM inlines them into the pretty writers.
macro_rules! compact { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Compact<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }
macro_rules! pairs { ($($n:ident: $k:ty, $v:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Pretty<'_, '_>, it: Iter<'_, $k, $v>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }
macro_rules! rows { ($($n:ident: $t:ty;)*) => { $(
    #[unsafe(no_mangle)]
    pub fn $n(s: Pretty<'_, '_>, it: &Vec<$t>) -> serde_json::Result<()> { s.collect_seq(it) }
)* } }

/// A row whose first word is not written: only the second and third fields form the pair.
#[repr(C)]
pub struct Kv<P, K, V>(pub P, pub K, pub V);
impl<P, K: Serialize, V: Serialize> Serialize for Kv<P, K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { (&self.1, &self.2).serialize(s) }
}
type U = std::num::NonZeroU64;
type V = std::num::NonZeroI64;
pairs! {
    a20_w2: A20, W<2>; a20_w3: A20, W<3>; a20_w5: A20, W<5>; a20_w7: A20, W<7>; a20_w9: A20, W<9>;
    a20_w11: A20, W<11>; a20_w23: A20, W<23>; a20_d7: A20, D<7>; a20_u64: A20, N64; a20_bool: A20, bool; a20_unit: A20, ();
    a32_w8: A32, W<8>; a32_w9: A32, W<9>; a32_w16: A32, W<16>; a32_unit: A32, ();
    u64_w6: N64, W<6>; u64_w8: N64, W<8>; u64_w9: N64, W<9>; u64_w11: N64, W<11>; u64_w27: N64, W<27>;
    u64_opt: N64, Option<Y>; u64_i64: U, V; u64_u64: U, U; i64n_w16: V, W<16>; i64n_w6: I64, W<6>;
    u64p_e: u64, E; u64p_w4: u64, W<4>; u64p_w5: u64, W<5>; u64p_w6: u64, W<6>;
    u32_w8: std::num::NonZeroU32, W<8>; u32n_w8: N32, W<8>;
    u32_u32: std::num::NonZeroU32, std::num::NonZeroU32; str_str: String, String; str_i64: String, i64;
    w2_u64: W<2>, N64; w22_w16: W<22>, W<16>; unit_w34: (), W<34>; str_bool: String, bool;
}
compact! {
    c_u64_w6: N64, W<6>; c_u64_w8: N64, W<8>; c_u64_w9: N64, W<9>; c_u64_u64: U, U; c_u64_i64: U, V;
    c_u64p_e: u64, E; c_u64p_w4: u64, W<4>; c_i64n_w6: I64, W<6>; c_u32_w8: N32, W<8>; c_i64_u64: V, N64;
    c_u32nz_w8: std::num::NonZeroU32, W<8>; c_u32_u32: u32, u32; c_str_bool: String, bool; c_str_str: String, String; c_str_i64: String, i64;
}
rows! { row_a20: A20; row_kv_u64: Kv<u64, N64, N64>; }
