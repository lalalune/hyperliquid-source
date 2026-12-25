//! Price text of a perp asset as non-zero units, node #115 0x28b5a70 and 0x518e370.
#![allow(dead_code)]
use base::err::L1Err;
use base::*;
use std::hint::black_box;
use std::num::NonZeroU64;
#[path = "l1/src/perp_meta.rs"]
mod perp_meta;
#[cfg(not(test))]
#[global_allocator]
static A: Jemalloc = Jemalloc;

mod bounded {
    use super::*;
    pub struct Text(pub String);
    impl Text {
        pub fn new(s: String) -> Result<Text, L1Err> {
            if s.len() <= 100 { Ok(Text(s)) } else { Err(L1Err::TooLong) }
        }
    }
}

#[inline(never)]
fn price_units(m: &Meta, asset: usize, text: String) -> Result<NonZeroU64, L1Err> {
    let text = bounded::Text::new(text)?.0;
    nonzero(scale(&parse(&text)?, 2, perp_meta::px_decimals(m, asset)).map_err(|_| L1Err::PxUnits))
}

fn nonzero(r: Result<u64, L1Err>) -> Result<NonZeroU64, L1Err> {
    let v = r?;
    if v == 0 {
        return Err(L1Err::PxUnits);
    }
    NonZeroU64::new(v).ok_or(L1Err::PxUnits)
}

#[inline(never)]
pub fn caller(m: &Meta, asset: usize, text: String) -> u64 {
    match price_units(m, asset, text) {
        Ok(v) => v.get(),
        Err(e) => {
            black_box(&e);
            0
        }
    }
}

fn main() {
    black_box(caller as fn(&Meta, usize, String) -> u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    // Stand-ins for the decimal library, which the harness only declares.
    #[unsafe(no_mangle)]
    fn exact(s: &str) -> Result<Decimal, DecErr> {
        s.parse().map(|v| Decimal([0, v, 0, 0])).map_err(|_| DecErr::A)
    }
    #[unsafe(no_mangle)]
    fn base2(_: &[u32; 3], _: u32, _: bool, _: bool, _: bool) -> Option<Decimal> {
        None
    }
    #[unsafe(no_mangle)]
    fn text_f64(s: &str) -> Result<f64, u8> {
        s.parse().map_err(|_| 0)
    }

    fn meta(dex: usize, sz_decimals: &[u8]) -> Meta {
        let assets = sz_decimals.iter().map(|&d| Asset { pre: [0; 29], sz_decimals: d, rest: [0; 2] }).collect();
        Meta { assets, pad: [0; 7], dex }
    }

    #[test]
    fn text_is_limited_to_100_bytes() {
        assert!(bounded::Text::new("1".repeat(100)).is_ok());
        assert!(matches!(bounded::Text::new("1".repeat(101)), Err(L1Err::TooLong)));
        assert!(matches!(price_units(&meta(0, &[]), 0, "1".repeat(101)), Err(L1Err::TooLong)));
    }

    #[test]
    fn zero_and_scaler_failure_are_the_same_error() {
        assert_eq!(nonzero(Ok(7)).unwrap().get(), 7);
        assert!(matches!(nonzero(Ok(0)), Err(L1Err::PxUnits)));
        // The scaler stand-in returns zero.
        assert!(matches!(price_units(&meta(0, &[2]), 0, "5".into()), Err(L1Err::PxUnits)));
    }

    #[test]
    fn unreadable_text_keeps_the_parser_error() {
        assert!(matches!(price_units(&meta(0, &[2]), 0, "x".into()), Err(L1Err::PxB0)));
    }

    #[test]
    fn digits_are_six_minus_size_decimals() {
        let m = meta(3, &[0, 5, 6]);
        assert_eq!([30_000, 30_001, 30_002].map(|a| perp_meta::px_decimals(&m, a)), [6, 1, 0]);
    }

    #[test]
    #[should_panic]
    fn asset_of_another_dex_panics() {
        perp_meta::px_decimals(&meta(3, &[0]), 20_000);
    }

    #[test]
    #[should_panic]
    fn more_than_six_size_decimals_panics() {
        perp_meta::px_decimals(&meta(0, &[7]), 0);
    }
}
