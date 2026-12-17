#![forbid(unsafe_code)]
#[inline(never)]
pub fn hex<'a>(out: &'a mut [u8], data: &[u8], trim: bool) -> &'a str {
    let digits = b"0123456789abcdef";
    out[0..2].copy_from_slice(b"0x");
    let mut i = 2;
    for &byte in data {
        for nibble in [byte >> 4, byte & 15] {
            if trim && i == 2 && nibble == 0 {
                continue;
            }
            out[i] = digits[nibble as usize];
            i += 1;
        }
    }
    if i == 2 && trim {
        out[i] = b'0';
        i += 1;
    }
    std::str::from_utf8(&out[..i]).unwrap()
}
