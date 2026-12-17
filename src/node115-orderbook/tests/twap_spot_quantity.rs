use node115_orderbook::twap::spot_quantity::plan as plan_spot;
use node115_twap_quantity::{State, TimestampMs, plan};
use std::num::NonZeroU64;
fn state() -> State {
    State {
        total: 1_000_000,
        filled: 0,
        slice_index: 1,
        duration: 600.0,
        jitter: false,
    }
}
fn quantity(s: State, price: u64) -> Option<u64> {
    plan_spot(s, NonZeroU64::new(price).unwrap(), 20).map(|p| p.quantity)
}
#[test]
fn strict_spot_threshold_and_ceil_minimum() {
    assert_eq!(quantity(state(), 2999), Some(1_000_000));
    assert_eq!(quantity(state(), 3000), Some(1_000_000));
    assert_eq!(quantity(state(), 3001), Some(399_860));
    assert_eq!(quantity(state(), 3100), Some(387_090));
    assert_eq!(quantity(state(), 10_000), Some(120_000));
    // At price > minimum notional, the ceiling minimum is one, not zero.
    assert_eq!(
        quantity(
            State {
                slice_index: 0,
                ..state()
            },
            1_200_000_001
        ),
        Some(1)
    );
    assert_eq!(
        quantity(
            State {
                slice_index: 0,
                ..state()
            },
            1_200_000_000
        ),
        Some(1)
    );
}
#[test]
fn terminal_rounding_guard_and_filled_guard() {
    assert_eq!(
        quantity(
            State {
                slice_index: 21,
                ..state()
            },
            3100
        ),
        Some(387_097)
    );
    assert_eq!(
        quantity(
            State {
                filled: 47_620,
                ..state()
            },
            3000
        ),
        None
    );
    assert_eq!(
        quantity(
            State {
                total: 0,
                ..state()
            },
            1
        ),
        None
    );
    assert_eq!(
        quantity(
            State {
                slice_index: 0,
                ..state()
            },
            3000
        ),
        Some(1_000_000)
    );
    assert_eq!(
        quantity(
            State {
                total: u64::MAX,
                slice_index: 0,
                ..state()
            },
            u64::MAX
        ),
        Some(1)
    );
}
#[test]
fn exact_price_scale_relation_preserves_shared_schedule() {
    // Independent unit conversion: multiplying price by 100 must cancel the
    // spot constants' factor of 100, including all shared jitter and cap paths.
    let mut checked = 0;
    for total in [0, 1, 99_999, 100_001, 1_000_003, u64::MAX] {
        for price in [1, 29, 30, 31, 101, 12_000_001, u64::MAX / 100] {
            for index in [0, 1, 20, 21, 22, u64::MAX] {
                for jitter in [false, true] {
                    for timestamp in [0, 19, 20, 39] {
                        let s = State {
                            total,
                            filled: total / 7,
                            slice_index: index,
                            jitter,
                            ..state()
                        };
                        let t = TimestampMs::new(timestamp).unwrap();
                        assert_eq!(
                            plan(s, NonZeroU64::new(price).unwrap(), t),
                            plan_spot(s, NonZeroU64::new(price * 100).unwrap(), timestamp)
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 2016);
}
