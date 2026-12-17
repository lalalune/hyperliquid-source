use node115_staking::snapshot::SelectedOwners;
use std::collections::BTreeMap;

fn weights(input: &[u64], n: u8) -> Vec<u64> {
    let rows = input
        .iter()
        .enumerate()
        .map(|(i, &x)| ([i as u8; 20], x))
        .collect::<BTreeMap<_, _>>();
    SelectedOwners(rows)
        .voting_weights(&(0..n).map(|i| [i; 20]).collect())
        .into_values()
        .collect()
}

#[test]
fn zero_selection_and_absent_protected_entries() {
    assert_eq!(weights(&[0; 3], 0), [333; 3]);
    assert_eq!(weights(&[0; 3], 2), [500, 500, 0]);
    assert_eq!(weights(&[], 5), [1; 5]);
    assert_eq!(weights(&[1], 4), [3001, 2001, 2001, 2001]);
}

#[test]
fn checked_prefix_and_floor() {
    assert_eq!(weights(&[1, u64::MAX], 4), [1, u64::MAX]);
    assert_eq!(
        weights(&[1, u64::MAX / 1000 + 1, 3], 4),
        [0, u64::MAX / 1000 + 1, 3]
    );
    assert_eq!(weights(&[u64::MAX / 1000], 0), [1000]);
    assert_eq!(weights(&[1, 2, 4], 3), [142, 285, 571]);
}

#[test]
fn protected_adjustment() {
    assert_eq!(weights(&[1; 4], 4), [250; 4]);
    assert_eq!(weights(&[1; 5], 4), [401, 401, 401, 401, 200]);
    assert_eq!(weights(&[1; 6], 5), [167, 167, 167, 167, 167, 166]);
    assert_eq!(weights(&[1; 7], 5), [285, 285, 285, 285, 285, 142, 142]);
}
