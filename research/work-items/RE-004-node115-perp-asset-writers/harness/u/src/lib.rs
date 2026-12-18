//! Hex text of a byte string, kept in its own crate as #115 reaches it through the GOT.
#![forbid(unsafe_code)]
const DIGITS: &[u8; 16] = b"0123456789abcdef";
/// Write `0x` and the hex digits of `bytes` into `out`.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    assert!(out.len() > 1 + bytes.len() * 2);
    out[0] = b'0';
    out[1] = b'x';
    let (mut at, first) = (2, bytes.first().copied().unwrap_or(0));
    if !(skip_leading_zero && first >> 4 == 0) { out[at] = DIGITS[usize::from(first >> 4)]; at += 1; }
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 { out[at] = DIGITS[usize::from(b >> 4)]; at += 1; }
        out[at] = DIGITS[usize::from(b & 0xf)];
        at += 1;
    }
    std::str::from_utf8(&out[..at]).unwrap_or("")
}
