//! Independent formatter for fixed-width address calls only.
#[inline(never)]
#[unsafe(no_mangle)]
pub fn render<'a>(dst: &'a mut [u8], input: &[u8], trim: bool) -> &'a str {
    assert!(!trim);
    let hex = b"0123456789abcdef";
    dst[..2].copy_from_slice(b"0x");
    for (n, &x) in input.iter().enumerate() {
        dst[2 + n * 2] = hex[(x >> 4) as usize];
        dst[3 + n * 2] = hex[(x & 15) as usize];
    }
    std::str::from_utf8(&dst[..2 + input.len() * 2]).unwrap()
}
