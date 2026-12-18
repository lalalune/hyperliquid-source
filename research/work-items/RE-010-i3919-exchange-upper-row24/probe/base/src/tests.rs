//! Target-grounded controls: +0x18 row stride, stable duplicate replacement,
//! 21-row sorting boundary, and 64/65 distinct-row representation boundary.
use super::l1x::L1Map;
fn rows(map: L1Map<u64, (u64, u64)>) -> (bool, Vec<(u64, (u64, u64))>) {
    match map {
        L1Map::Small(v) => (false, v.into()),
        L1Map::Large(v) => (true, v.into_iter().collect()),
    }
}
#[test]
fn boundary_counts_and_reverse_order() {
    assert_eq!(std::mem::size_of::<(u64, (u64, u64))>(), 24);
    for n in [0, 1, 2, 20, 21, 64, 65, 128] {
        let input: Vec<_> = (0..n).rev().map(|k| (k, (k + 100, k + 200))).collect();
        let (large, actual) = rows(L1Map::from_rows(input));
        assert_eq!(large, n > 64);
        assert_eq!(actual, (0..n).map(|k| (k, (k + 100, k + 200))).collect::<Vec<_>>());
    }
}
#[test]
fn last_duplicate_wins_and_threshold_is_after_dedup() {
    let input = vec![(u64::MAX, (1, 2)), (0, (3, 4)), (u64::MAX, (5, 6)),
                     (0, (7, 8)), (u64::MAX, (9, 10))];
    assert_eq!(rows(L1Map::from_rows(input)),
               (false, vec![(0, (7, 8)), (u64::MAX, (9, 10))]));
    let input = (0..130).map(|i| (i % 65, (i, i + 1))).collect();
    let (large, actual) = rows(L1Map::from_rows(input));
    assert!(large);
    assert_eq!(actual, (0..65).map(|k| (k, (k + 65, k + 66))).collect::<Vec<_>>());
    let input = (0..128).map(|i| (i % 64, (i, i + 1))).collect();
    let (large, actual) = rows(L1Map::from_rows(input));
    assert!(!large);
    assert_eq!(actual, (0..64).map(|k| (k, (k + 64, k + 65))).collect::<Vec<_>>());
}
