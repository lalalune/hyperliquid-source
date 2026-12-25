//! Product of two quantities in the units of a spot pair.

use std::hint::black_box;

use crate::meta::SpotMeta;

/// Target `0x3c201e0` (421 B): `a * b / 10^(wei - sz decimals)` of the second token,
/// dividing first when the product overflows. 0 stands for "no value".
#[inline(never)]
pub fn scaled_product_3c201e0(a: u64, b: u64, spot: usize, meta: &SpotMeta) -> u64 {
    let d = meta.token(crate::spot_meta::spot(&meta.spot_infos, spot)[1]).wei_per_sz();
    'none: {
        let value = match a.checked_mul(b) {
            Some(product) => product / d,
            None => {
                let (mut a, mut b) = (a, b);
                if a % d == 0 {
                    a = a / d;
                } else if b % d == 0 {
                    b = b / d;
                } else {
                    let larger = a.max(b) / d;
                    b = a.min(b);
                    a = larger;
                }
                match a.checked_mul(b) {
                    Some(product) => product,
                    None => break 'none,
                }
            }
        };
        if value == 0 {
            break 'none;
        }
        return value;
    }
    0
}

#[inline(never)]
pub fn anchor() {
    black_box(scaled_product_3c201e0 as fn(u64, u64, usize, &SpotMeta) -> u64);
}
