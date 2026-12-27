#![no_std]

#[no_mangle]
pub extern "C" fn encode(out: &mut [u8; 128], a: i64, b: u64, c: u64, d: i64) {
    for (word, (fill, payload)) in out.chunks_exact_mut(32).zip([
        ((a >> 63) as u8, a.to_be_bytes()),
        (0, b.to_be_bytes()),
        (0, c.to_be_bytes()),
        ((d >> 63) as u8, d.to_be_bytes()),
    ]) {
        word[..24].fill(fill);
        word[24..].copy_from_slice(&payload);
    }
}

#[no_mangle]
pub extern "C" fn baseline(out: &mut [u8; 128], a: i64, b: u64, c: u64, d: i64) {
    out.fill(0);
    out[..24].fill((a >> 63) as u8);
    out[24..32].copy_from_slice(&a.to_be_bytes());
    out[56..64].copy_from_slice(&b.to_be_bytes());
    out[88..96].copy_from_slice(&c.to_be_bytes());
    out[96..120].fill((d >> 63) as u8);
    out[120..].copy_from_slice(&d.to_be_bytes());
}
