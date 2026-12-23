use node115_twap_quantity::{State, TimestampMs, plan};
#[path = "../spot.rs"]
mod spot;
use spot::plan_spot;
use std::num::NonZeroU64;

fn quantity(total: u64, price: u64, filled: u64, index: u64) -> Option<u64> {
    let state = State {
        total,
        filled,
        slice_index: index,
        duration: 600.0,
        jitter: false,
    };
    plan_spot(state, NonZeroU64::new(price)?, TimestampMs::new(0)?).map(|s| s.quantity)
}

#[test]
fn strict_cutoff_and_overflow() {
    assert_eq!(quantity(2_999_999_999, 1, 0, 0), Some(2_999_999_999));
    assert_eq!(quantity(3_000_000_000, 1, 0, 0), Some(3_000_000_000));
    assert_eq!(quantity(3_000_000_001, 1, 0, 0), Some(1_200_000_000));
    // Low product word is zero. The overflow bit still selects the minimum.
    assert_eq!(quantity(2, 1 << 63, 0, 0), Some(1));
    assert_eq!(quantity(3, 1_200_000_000, 0, 0), Some(1));
    assert_eq!(quantity(3, 1_199_999_999, 0, 0), Some(2));
}

#[test]
fn minimum_then_trim_and_terminal_bypass() {
    assert_eq!(quantity(500_000_000, 7, 0, 1), Some(171_420_000));
    assert_eq!(quantity(500_000_000, 7, 0, 21), Some(171_428_572));
    assert_eq!(quantity(500_000_000, 7, 1, 0), None);
    assert_eq!(quantity(500_000_000, 7, 500_000_000, 21), None);
    assert_eq!(quantity(500_000_000, 7, 100_000_001, 21), Some(399_999_999));
}

#[test]
fn market_choice_changes_the_same_order() {
    let state = State {
        total: 30_000_000,
        filled: 0,
        slice_index: 0,
        duration: 600.0,
        jitter: false,
    };
    let price = NonZeroU64::new(100).unwrap();
    let now = TimestampMs::new(0).unwrap();
    assert_eq!(plan(state, price, now).unwrap().quantity, 120_000);
    assert_eq!(plan_spot(state, price, now).unwrap().quantity, 30_000_000);
}
