// RE-008. #115 stake fold call sites. Input views follow the earlier
// consensus-staking-logic comparison. See README for the measured scope.
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

type Key = [u8; 20];
type Stakes = L1Map<Key, u64>;

#[inline(never)]
#[track_caller]
pub fn sum(values: impl Iterator<Item = u64>) -> u64 {
    // Retain the caller metadata across this comparison boundary.
    std::hint::black_box(std::panic::Location::caller());
    values.fold(0, u64::saturating_add)
}

fn entries(m: &Stakes) -> impl Iterator<Item = u64> + '_ {
    match m {
        L1Map::Small(d) => L1Iter::Small(d.iter()),
        L1Map::Large(b) => L1Iter::Large(b.iter()),
    }
    .map(|(_, n)| *n)
}

#[inline(always)]
fn total(m: &Stakes) -> u64 {
    let out = sum(entries(m));
    out
}
fn selected(m: &Stakes, keys: &BTreeSet<Key>) -> u64 {
    let out = sum(keys.iter().filter_map(|k| {
        let stake = lookup(m, k);
        // The selected descriptor has a second borrowed input at +80.
        let _ = &keys;
        stake.copied()
    }));
    out
}

#[inline(never)]
pub fn quorum(stakes: &Stakes, validators: &BTreeSet<Key>) -> bool {
    let x = selected(stakes, validators);
    let y = total(stakes);
    u128::from(x) * 3 > u128::from(y) * 2
}

#[inline(always)]
fn lookup<'a>(m: &'a Stakes, key: &Key) -> Option<&'a u64> {
    match m {
        L1Map::Small(d) => bsearch_small(d, key).ok().map(|i| &d[i].1),
        L1Map::Large(b) => b.get(key),
    }
}

// The comparison uses the independent L1Map, L1Iter and bsearch_small
// definitions from RE-008-node115-consensus-staking-logic-byte-matches.
include!("views.rs");

#[test]
fn stake_boundaries() {
    let rows = [([1; 20], 2), ([2; 20], 1)];
    for m in [
        L1Map::Small(VecDeque::from(rows)),
        L1Map::Large(BTreeMap::from(rows)),
    ] {
        assert!(!quorum(&m, &BTreeSet::new()));
        assert!(!quorum(&m, &BTreeSet::from([[1; 20], [3; 20]])));
        assert!(quorum(&m, &BTreeSet::from([[1; 20], [2; 20]])));
    }
    let overflow = L1Map::Small(VecDeque::from([([1; 20], u64::MAX), ([2; 20], 1)]));
    assert_eq!(total(&overflow), u64::MAX);
    assert_eq!(
        selected(&overflow, &BTreeSet::from([[2; 20], [1; 20]])),
        u64::MAX
    );
}
