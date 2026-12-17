//! Checked selection and comparison at #115 0x3bcad50 (base/src/quorum_policy.rs:72:9).
use crate::l1_map::L1Map;
use std::collections::BTreeSet;

/// Return whether the keys present in both inputs account for strictly more
/// than two thirds of the map's weight. Missing keys contribute nothing.
/// Either sum overflowing a u64 makes the comparison false.
#[must_use]
pub fn selected_weight_exceeds_two_thirds(
    weights: &L1Map<[u8; 20], u64>,
    selected: &BTreeSet<[u8; 20]>,
) -> bool {
    compare_weights(
        selected.iter().filter_map(|key| weights.get(key)),
        weights.iter(),
    )
}

// The selected fold returns a separate status and sum at 0x43516d0.
#[inline(never)]
fn selected_sum<'a>(mut values: impl Iterator<Item = &'a u64>) -> Option<u64> {
    values.try_fold(0_u64, |sum, &weight| sum.checked_add(weight))
}

// At 0x422e280 the second iterator is consumed even if the first fold failed.
// Both products use the full unsigned width, including the carry bit of 2 * total.
#[inline(never)]
#[track_caller]
fn compare_weights<'a>(
    selected: impl Iterator<Item = &'a u64>,
    rows: impl Iterator<Item = (&'a [u8; 20], &'a u64)>,
) -> bool {
    let basis = selected_sum(selected);
    let mut total = 0_u64;
    for (_, &weight) in rows {
        let Some(sum) = total.checked_add(weight) else {
            return false;
        };
        total = sum;
    }
    basis.is_some_and(|sum| u128::from(total) * 2 < u128::from(sum) * 3)
}
