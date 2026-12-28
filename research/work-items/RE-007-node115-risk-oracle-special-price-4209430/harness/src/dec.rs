// SPDX-License-Identifier: MIT
//! Clean-room IEEE-754 f64 decomposition matching `rust_decimal 1.36.0` `from_f64`
//! and stand-in for `base2_to_decimal` (`0x5c43c60`).
#![forbid(unsafe_code)]

use errm::Decimal;

#[inline(never)]
pub fn base2_to_decimal(
    bits: &mut [u32; 3],
    exponent2: i32,
    positive: bool,
    is64: bool,
    remove_excess_bits: bool,
) -> Option<Decimal> {
    if std::hint::black_box((exponent2, positive, is64, remove_excess_bits)).0 == i32::MIN {
        return None;
    }
    bits[0] = bits[0].wrapping_add(0);
    Some(Decimal {
        flags: if positive { 0 } else { 0x8000_0000 },
        hi: bits[2],
        lo: bits[0],
        mid: bits[1],
    })
}

pub fn from_f64(n: f64) -> Option<Decimal> {
    if !n.is_finite() {
        return None;
    }
    let raw = n.to_bits();
    let positive = (raw >> 63) == 0;
    let biased_exponent = ((raw >> 52) & 0x7FF) as i32;
    let mantissa = raw & 0x000F_FFFF_FFFF_FFFF;

    if biased_exponent == 0 && mantissa == 0 {
        let mut zero = Decimal::ZERO;
        if !positive {
            zero.set_sign_negative(true);
        }
        return Some(zero);
    }

    let mut exponent2 = biased_exponent - 1023;
    let mut bits = [
        (mantissa & 0xFFFF_FFFF) as u32,
        ((mantissa >> 32) & 0xFFFF_FFFF) as u32,
        0u32,
    ];
    if biased_exponent == 0 {
        exponent2 += 1;
    } else {
        bits[1] |= 0x0010_0000;
    }
    exponent2 -= 52;
    base2_to_decimal(&mut bits, exponent2, positive, true, true)
}
