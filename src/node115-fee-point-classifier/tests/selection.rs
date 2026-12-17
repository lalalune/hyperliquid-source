// SPDX-License-Identifier: MIT
#[path = "../selection.rs"]
mod selection;

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use node115_fee_point_classifier::{Classification::*, Point, SCALE_BITS, classify};
use selection::Direction::*;

#[test]
fn same_bound_keeps_first_lower_but_replaces_higher() {
    let point = Point {
        quantity: 1,
        scale_bits: SCALE_BITS[0],
        t_bits: 0,
        d_bits: 0,
        q_bits: 0,
        m_bits: 0,
        h_bits: 1f64.to_bits(),
    };
    let first = classify(point).unwrap();
    let last = classify(Point {
        m_bits: (-1f64).to_bits(),
        ..point
    })
    .unwrap();
    assert_eq!(first, RoundedMagnitudeAtLeastQuantity);
    assert_eq!(last, NetAndBaseNegative);
    for (direction, initial, expected) in [(Lower, u64::MAX, first), (Higher, 0, last)] {
        let bound = AtomicU64::new(initial);
        let local = direction.select_failure(Pass, first, 7, &bound);
        assert_eq!(local, first);
        assert_eq!(bound.load(Relaxed), 7);
        assert_eq!(direction.stop_after_point(local, 7, 7), direction == Lower);
        assert_eq!(direction.select_failure(local, last, 7, &bound), expected);
        assert!(direction.stop_after_point(Pass, 7, initial ^ u64::MAX));
    }
}
