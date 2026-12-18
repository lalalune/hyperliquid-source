// SPDX-License-Identifier: MIT
//! RE-007 #3916. Serialize a raw margin tier before registration.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::cell::Cell;
use std::hint::black_box;
use std::num::NonZeroU8;

#[derive(Serialize)]
struct MaxLeverage(NonZeroU8);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawMarginTier {
    // Delay the read until after serialization of the field name.
    lower_bound: Cell<u64>,
    max_leverage: MaxLeverage,
}

fn tier(bound: u64, leverage: u8) -> Option<RawMarginTier> {
    Some(RawMarginTier {
        lower_bound: Cell::new(bound),
        max_leverage: MaxLeverage(NonZeroU8::new(leverage)?),
    })
}

fn main() {
    let tiers = black_box(vec![tier(0, 25).unwrap()]);
    let _ = black_box(rmp_serde::to_vec(&tiers));
    let _ = black_box(rmp_serde::to_vec_named(&tiers));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_keys_and_unsigned_widths() {
        let row = tier(u64::MAX, 255).unwrap();
        let mut expected = b"\x82\xaalowerBound\xcf".to_vec();
        expected.extend(u64::MAX.to_be_bytes());
        expected.extend(b"\xabmaxLeverage\xcc\xff");
        assert_eq!(rmp_serde::to_vec_named(&row).unwrap(), expected);
    }

    #[test]
    fn compact_rows_preserve_order_and_field_boundaries() {
        let rows = [
            tier(0, 1).unwrap(),
            tier(128, 127).unwrap(),
            tier(256, 128).unwrap(),
        ];
        assert_eq!(
            rmp_serde::to_vec(&rows).unwrap(),
            [0x93, 0x92, 0, 1, 0x92, 0xcc, 128, 127, 0x92, 0xcd, 1, 0, 0xcc, 128]
        );
    }

    #[test]
    fn leverage_has_no_zero_value() {
        assert!(tier(0, 0).is_none());
        assert_eq!(std::mem::size_of::<RawMarginTier>(), 16);
        assert_eq!(std::mem::offset_of!(RawMarginTier, max_leverage), 8);
    }
}
