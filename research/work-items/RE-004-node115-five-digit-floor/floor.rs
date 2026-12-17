#![no_std]

/// Drop all but the leading five decimal digits, preserving magnitude.
#[unsafe(no_mangle)]
pub fn floor_five(x: u64) -> u64 {
    let unit = if x < 100_000 {
        1
    } else {
        let mut scale = 10_u64;
        let mut digits = x / 10;
        loop {
            // Only one more decimal boundary fits in u64 at this point.
            if scale == 100_000_000_000_000 {
                break if x < 10_000_000_000_000_000_000 {
                    scale
                } else {
                    scale * 10
                };
            }
            if !(digits >= 100_000) {
                break scale;
            }
            digits /= 10;
            scale *= 10;
        }
    };
    (x / unit).saturating_mul(unit)
}
