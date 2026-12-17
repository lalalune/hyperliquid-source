#![forbid(unsafe_code)]
//! Stand-in for impl-serde 0.4.0 `serialize::to_hex_raw`, reached through the GOT in node #115. Its bytes are not claimed.

static CHARS: &[u8] = b"0123456789abcdef";

#[inline(never)]
pub fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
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
    core::str::from_utf8(&v[0..idx]).unwrap()
}

#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct Time(pub chrono::NaiveDateTime);

/// Stand-in for impl-serde 0.4.0 `serialize::serialize_raw` (generic, instantiated downstream). Bytes not claimed.
pub fn serialize_raw<S: serde::Serializer>(slice: &mut [u8], bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        serializer.serialize_str("0x")
    } else {
        serializer.serialize_str(to_hex_raw(slice, bytes, false))
    }
}
