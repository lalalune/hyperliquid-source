//! Divisor path for Linux x86-64 node #115, SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
use node115_u128_binary64::binary64_bits;

/// Local paths through the scale byte of #115's caller at 0x5c44b40.
/// This classifies raw flags, including scales outside the decimal API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DivisorPath {
    /// Direct signed conversion, bypassing the unsigned helper.
    Unscaled,
    /// Integer denominator and the bits returned for it at 0x5c44d37.
    Scaled { denominator: u128, bits: u64 },
    /// Branch to 0x5c44dd0 before quotient computation.
    Overflow,
}

/// Project the divisor independently of coefficient and sign. Assumes normal
/// intervening helper returns. This does not validate a decimal or model panic.
pub const fn decimal_divisor_path(flags: u32) -> DivisorPath {
    let scale = (flags >> 16) & 0xff;
    if scale == 0 {
        return DivisorPath::Unscaled;
    }
    match 10_u128.checked_pow(scale) {
        Some(denominator) => DivisorPath::Scaled {
            denominator,
            bits: binary64_bits(denominator),
        },
        None => DivisorPath::Overflow,
    }
}
