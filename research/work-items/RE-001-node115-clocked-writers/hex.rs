#[inline(never)]
pub fn hex<'a>(out: &'a mut [u8], src: &[u8], upper: bool) -> &'a str {
    out[..2].copy_from_slice(b"0x");
    let digits = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    for (pair, b) in out[2..].chunks_exact_mut(2).zip(src) {
        pair[0] = digits[usize::from(b >> 4)];
        pair[1] = digits[usize::from(b & 15)];
    }
    std::str::from_utf8(out).unwrap()
}
