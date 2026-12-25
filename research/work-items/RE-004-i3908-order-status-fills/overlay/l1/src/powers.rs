//! Table for sizes, 0x60d448. The price table in fills.rs is 0x5ed748; both hold the same 256 values.
/// Entry `i` is 10^i, built by repeated multiplication, for every `u8`.
static SIZE_POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
};

#[inline]
pub(crate) fn size_pow10(decimals: u8) -> f64 {
    SIZE_POW10[decimals as usize]
}
