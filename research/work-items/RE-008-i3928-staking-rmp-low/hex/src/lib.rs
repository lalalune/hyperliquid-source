#![forbid(unsafe_code)]
pub fn encode<'a>(out: &'a mut [u8], bytes: &[u8], trim: bool) -> &'a str {
    let digits = b"0123456789abcdef";
    out[..2].copy_from_slice(b"0x");
    let mut len = 2;
    for &byte in bytes {
        for nibble in [byte >> 4, byte & 15] {
            if !trim || len > 2 || nibble != 0 {
                out[len] = digits[nibble as usize];
                len += 1;
            }
        }
    }
    std::str::from_utf8(&out[..len]).unwrap()
}
