// SPDX-License-Identifier: MIT
//! Target-grounded boundary and adversarial tests for `node115-stake-count-gate`
//! (Node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_stake_count_gate::{evaluate, Key};
use std::collections::{BTreeMap, BTreeSet};

fn key(b: u8) -> Key {
    let mut k = [0u8; 20];
    k[0] = b;
    k
}

#[test]
fn duplicate_first_keys_are_deduplicated_unlike_raw_fold() {
    let mut weights = BTreeMap::new();
    weights.insert(key(1), 10);
    weights.insert(key(2), 10);
    let members = BTreeSet::from([key(1)]);
    // Passing key(1) 5 times still selects weight 10 / 20 (50% <= 2/3) -> false!
    assert!(!evaluate(
        &[key(1), key(1), key(1), key(1), key(1)],
        &[key(1)],
        &weights,
        0.0,
        &members
    ));
}

#[test]
fn exact_two_thirds_stake_tie_fails_before_count_gate_and_u64_max_widens() {
    let exact_two_thirds = (u64::MAX / 3) * 2;
    let rem = u64::MAX - exact_two_thirds;
    let mut weights = BTreeMap::new();
    weights.insert(key(1), exact_two_thirds);
    weights.insert(key(2), rem);
    let members = BTreeSet::from([key(1)]);

    // Exact 2/3 tie: fails even with fraction == 0.0.
    assert!(!evaluate(&[key(1)], &[key(1)], &weights, 0.0, &members));

    // +1 above 2/3 passes stake gate and short-circuits count gate on +0.0 and -0.0.
    weights.insert(key(1), exact_two_thirds + 1);
    weights.insert(key(2), rem - 1);
    assert!(evaluate(&[key(1)], &[], &weights, 0.0, &BTreeSet::new()));
    assert!(evaluate(&[key(1)], &[], &weights, -0.0, &BTreeSet::new()));
}

#[test]
fn count_gate_strict_float_boundaries_nan_inf_and_negative_fraction() {
    let mut weights = BTreeMap::new();
    weights.insert(key(1), 3);
    weights.insert(key(2), 1);
    let members = BTreeSet::from([key(1), key(2), key(3), key(4)]);

    // 2 of 4 members matched: 2.0 > 0.5 * 4.0 (2.0 > 2.0) is FALSE (strict `>`).
    assert!(!evaluate(&[key(1)], &[key(1), key(2)], &weights, 0.5, &members));
    // Duplicate key(1) in second_keys does not inflate match count past 2.
    assert!(!evaluate(
        &[key(1)],
        &[key(1), key(1), key(2), key(2)],
        &weights,
        0.5,
        &members
    ));
    // 3 of 4 members matched: 3.0 > 2.0 -> TRUE.
    assert!(evaluate(
        &[key(1)],
        &[key(1), key(2), key(3)],
        &weights,
        0.5,
        &members
    ));

    // NaN and +INFINITY always fail strict `>`.
    assert!(!evaluate(
        &[key(1)],
        &[key(1), key(2), key(3), key(4)],
        &weights,
        f64::NAN,
        &members
    ));
    assert!(!evaluate(
        &[key(1)],
        &[key(1), key(2), key(3), key(4)],
        &weights,
        f64::INFINITY,
        &members
    ));

    // Negative fraction with nonempty members: 0.0 > -0.1 * 4.0 (-0.4) -> TRUE.
    assert!(evaluate(&[key(1)], &[], &weights, -0.1, &members));
    // Negative fraction with empty members: 0.0 > -0.0 -> FALSE.
    assert!(!evaluate(&[key(1)], &[], &weights, -0.1, &BTreeSet::new()));
}
