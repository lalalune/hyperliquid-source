use std::collections::BTreeMap;
use node115_staking_weight_comparison::{Key, exceeds_threshold, row_fields};

fn k(n: u8) -> Key {
    let mut out = [0u8; 32];
    out[31] = n;
    out
}

#[test]
fn quorum_exact_two_thirds_boundary_and_u128_no_truncation() {
    // 2/3 exact is NOT > 2/3; +1 IS > 2/3 even at huge u64 values near u64::MAX/3.
    let big = 1u64 << 61;
    let map = BTreeMap::from([(k(1), big), (k(2), big), (k(3), big)]);
    assert!(!exceeds_threshold(&map, [k(1), k(2)]));
    let map_plus = BTreeMap::from([(k(1), big + 1), (k(2), big), (k(3), big)]);
    assert!(exceeds_threshold(&map_plus, [k(1), k(2)]));
}

#[test]
fn checked_add_overflow_returns_false_for_selected_and_total() {
    let map_tot_ovf = BTreeMap::from([(k(1), u64::MAX), (k(2), 1)]);
    assert!(!exceeds_threshold(&map_tot_ovf, [k(1)]));
    let map_sel_ovf = BTreeMap::from([(k(1), u64::MAX)]);
    assert!(!exceeds_threshold(&map_sel_ovf, [k(1), k(1)]));
}

#[test]
fn unknown_keys_ignored_and_row_fields_roundtrip() {
    let map = BTreeMap::from([(k(1), 7), (k(2), 3)]);
    assert!(exceeds_threshold(&map, [k(99), k(1)]));
    assert!(!exceeds_threshold(&map, [k(99), k(2)]));
    let mut raw = [0u8; 40];
    raw[..32].copy_from_slice(&k(7));
    raw[32..].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(row_fields(&raw), (k(7), 0x1122_3344_5566_7788));
}
