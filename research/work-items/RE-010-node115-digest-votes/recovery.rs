#![forbid(unsafe_code)]
#[inline(never)]
pub fn recover(sig: &[u8; 65], msg: &[u8; 32]) -> Result<[u8; 20], usize> {
    std::hint::black_box((sig, msg));
    std::hint::black_box(Ok([0; 20]))
}
