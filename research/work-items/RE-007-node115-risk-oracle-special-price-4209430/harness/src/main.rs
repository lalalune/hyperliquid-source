// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 `0x4209430..0x42096c9` (665 B, NO-LSDA):
//! Reference oracle special-price f64-to-scaled-NonZeroU64 converter (6 decimals, Round::HalfEven).
#![forbid(unsafe_code)]

mod dec;
mod qtys;

use errm::{Decimal, Error};
use std::num::NonZeroU64;

fn decimal_from_f64(v: f64) -> Result<Decimal, Error> {
    Ok(dec::from_f64(v).ok_or(Error::E176)?)
}

/// Target `0x4209430..0x42096c9` (665 B, NO-LSDA).
/// Called through GOT `0x64e8cc8` from `0x366f920` (`node115-risk-oracle-special-duration-366f900`).
#[inline(never)]
pub fn special_price_4209430(_which: u8, proposed: f64) -> Result<NonZeroU64, Error> {
    qtys::px(decimal_from_f64(proposed)?, 6)
}

/// Second drop site in the caller CGU so `drop_in_place<Error>` (`0x42320d0`) remains out-of-line.
pub fn drop_anchor(r: Result<(), Error>) -> bool {
    r.is_ok()
}

fn main() {
    let _ = std::hint::black_box(special_price_4209430 as fn(u8, f64) -> Result<NonZeroU64, Error>);
    let _ = std::hint::black_box(drop_anchor as fn(Result<(), Error>) -> bool);
    let _ = std::hint::black_box(
        dec::base2_to_decimal as fn(&mut [u32; 3], i32, bool, bool, bool) -> Option<Decimal>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_finite_inputs_return_e176() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(special_price_4209430(0, bad), Err(Error::E176)));
        }
    }

    #[test]
    fn signed_zeros_refused_with_e173() {
        assert!(matches!(special_price_4209430(0, 0.0), Err(Error::E173)));
        assert!(matches!(special_price_4209430(1, -0.0), Err(Error::E173)));
    }

    #[test]
    fn negative_finite_mapped_to_e173() {
        assert!(matches!(special_price_4209430(0, -1.5), Err(Error::E173)));
    }

    #[test]
    fn positive_normal_and_subnormal_return_nonzero() {
        assert!(special_price_4209430(0, 1.5).is_ok());
        assert!(special_price_4209430(1, f64::from_bits(1)).is_ok());
    }

    #[test]
    fn error_and_result_layout_invariants() {
        assert_eq!(std::mem::size_of::<Error>(), 112);
        assert_eq!(std::mem::align_of::<Error>(), 16);
        assert_eq!(std::mem::size_of::<Result<NonZeroU64, Error>>(), 112);
        assert_eq!(std::mem::size_of::<Result<u64, Error>>(), 112);
    }
}
