//! 0x-prefixed hex of 20- and 32-byte values, after impl-serde 0.4.0 (MIT/Apache-2.0, Parity Technologies).
use serde::ser::{Serialize, Serializer};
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
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 42], &self.0, s) }
}
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 66], &self.0, s) }
}
