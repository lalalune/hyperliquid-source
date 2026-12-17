#[path = "../decimal_divisor.rs"]
mod decimal_divisor;
use decimal_divisor::{decimal_divisor_path, DivisorPath};

#[test]
fn raw_scale_boundaries_and_ignored_bits() {
    for extra in [0, 0x8000_0000, 0xff00_ffff] {
        let path = |scale: u32| decimal_divisor_path(extra | (scale << 16));
        assert_eq!(path(0), DivisorPath::Unscaled);
        for scale in [1, 19, 20, 23, 28, 29, 31, 32, 38] {
            let denominator = 10_u128.pow(scale);
            assert_eq!(
                path(scale),
                DivisorPath::Scaled {
                    denominator,
                    bits: (denominator as f64).to_bits(),
                }
            );
        }
        for scale in [39, 63, 64, 96, 128, 255] {
            assert_eq!(path(scale), DivisorPath::Overflow);
        }
    }
}
