use exchange::bole_position::{
    check_min_notional, Leg, LegFault, LegStatus, Position, UserPositions,
};
use exchange::bole_reserve::{ReserveRecord, BOLE_SCALE};
use exchange::token_scaling::{ScalingError, TokenDecimals};
use std::collections::VecDeque;

fn reserve(price: u64, borrow: u64, supply: u64) -> ReserveRecord {
    let mut row = ReserveRecord([0; 0xb0]);
    for (at, value) in [(0x10, price), (0x58, borrow), (0x78, supply)] {
        row.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    row
}

fn position(borrow: u64, supply: u64) -> Position {
    Position {
        borrow: Leg {
            carried: u64::MAX,
            shares: borrow,
        },
        supply: Leg {
            carried: 0,
            shares: supply,
        },
    }
}

fn decimals(diff: u8) -> TokenDecimals {
    TokenDecimals {
        sz_decimals: 0,
        wei_decimals: diff,
    }
}

#[test]
fn both_representations_use_the_right_leg_and_round_the_threshold_up() {
    let values = [
        (0, position(3, 3)),
        (1, position(4, 4)),
        (2, position(0, 0)),
    ];
    let mut q = VecDeque::with_capacity(3);
    q.extend([values[2], values[0], values[1]]);
    q.pop_front();
    q.push_back(values[2]);
    assert!(!q.as_slices().1.is_empty());
    // ceil(100_000_000 / 30_000_000) = 4. Three shares become four
    // on the borrow leg but only three on supply.
    let r = reserve(30_000_000, BOLE_SCALE + 1, BOLE_SCALE + 1);
    for map in [UserPositions::Small(q), UserPositions::Large(values.into())] {
        let check = |key, borrow| check_min_notional(&map, key, borrow, &r, &[decimals(0); 2]);
        assert_eq!(check(0, true), Ok(LegStatus::Accepted));
        assert_eq!(check(0, false), Ok(LegStatus::BelowMinimum));
        assert_eq!(check(1, false), Ok(LegStatus::Accepted));
        assert_eq!(check(2, true), Ok(LegStatus::Accepted));
        assert_eq!(check(u64::MAX, false), Ok(LegStatus::Accepted));
        assert_eq!(
            check_min_notional(&map, 0, true, &r, &[decimals(1)]),
            Ok(LegStatus::BelowMinimum)
        );
    }
}

#[test]
fn metadata_and_price_are_consulted_only_for_nonzero_converted_amounts() {
    let mut map = UserPositions::new();
    map.insert(0, position(u64::MAX, 1));
    let r = reserve(0, u64::MAX, BOLE_SCALE - 1);
    assert_eq!(
        check_min_notional(&map, 0, true, &r, &[]),
        Ok(LegStatus::ConversionFailed)
    );
    assert_eq!(
        check_min_notional(&map, 0, false, &r, &[]),
        Ok(LegStatus::Accepted)
    );
    let r = reserve(0, BOLE_SCALE, BOLE_SCALE);
    let check = |metadata: &[TokenDecimals]| check_min_notional(&map, 0, false, &r, metadata);
    assert_eq!(
        check(&[]),
        Err(LegFault::Metadata(ScalingError::TokenIndexOutOfBounds {
            index: 0,
            len: 0
        }))
    );
    assert_eq!(
        check(&[decimals(20)]),
        Err(LegFault::Metadata(ScalingError::InvalidDecimalDifference))
    );
    assert_eq!(check(&[decimals(0)]), Err(LegFault::ZeroOraclePrice));
    let r = reserve(1, BOLE_SCALE, BOLE_SCALE);
    assert_eq!(
        check_min_notional(&map, 0, true, &r, &[decimals(19)]),
        Ok(LegStatus::ConversionFailed)
    );
}

#[test]
fn rounded_threshold_preserves_the_full_u64_range() {
    use exchange::token_scaling::scale_div_rounded;
    use std::num::NonZeroU64;
    let three = NonZeroU64::new(3).unwrap();
    assert_eq!(scale_div_rounded(1, 10, three, false), Some(3));
    assert_eq!(scale_div_rounded(1, 10, three, true), Some(4));
    let ten = NonZeroU64::new(10).unwrap();
    assert_eq!(scale_div_rounded(u64::MAX, 10, ten, true), Some(u64::MAX));
    assert_eq!(scale_div_rounded(u64::MAX, 10, three, false), None);
    assert_eq!(
        decimals(19).checked_scale(),
        Some(10_000_000_000_000_000_000)
    );
    assert_eq!(decimals(20).checked_scale(), None);
}
