//! The two-rule quorum check, 0x3686d90 and 0x36872c0.

use bridge::hard_quorum::{HardVoter, NoVoter, QuorumRule, Voters};
use bridge::small_map::SmallMap;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// Passes from a fixed number of voters and records each set it sees.
struct AtLeast(usize, RefCell<Vec<Vec<u32>>>);

impl AtLeast {
    fn new(count: usize) -> Self {
        Self(count, RefCell::default())
    }
}

impl QuorumRule<u32> for AtLeast {
    fn is_quorum(&self, voters: &BTreeSet<u32>) -> bool {
        self.1.borrow_mut().push(voters.iter().copied().collect());
        voters.len() >= self.0
    }
}

/// A hard voter whose rule needs two votes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Pair(u8);

impl HardVoter for Pair {
    fn is_quorum(voters: &BTreeSet<Self>) -> bool {
        voters.len() >= 2
    }
}

fn flat<K, V: Copy>(keys: Vec<K>, value: V) -> SmallMap<K, V> {
    SmallMap::Flat(keys.into_iter().map(|key| (key, value)).collect())
}

#[test]
fn only_the_ordinary_rule_counts_without_hard_voters() {
    let voters: Voters<u32, NoVoter, u8> = Voters {
        ordinary: flat(vec![2, 5, 9], 7),
        hard: flat(vec![], 7),
    };
    let rule = AtLeast::new(3);
    assert!(voters.has_quorum(&rule));
    assert_eq!(*rule.1.borrow(), [vec![2, 5, 9]]);
    assert!(!voters.has_quorum(&AtLeast::new(4)));
}

#[test]
fn both_map_forms_give_the_same_voters() {
    let rows = (0..40).map(|key| (key, ())).collect::<BTreeMap<_, _>>();
    let voters: Voters<u32, NoVoter, ()> = Voters {
        ordinary: SmallMap::Tree(rows),
        hard: SmallMap::Tree(BTreeMap::new()),
    };
    let rule = AtLeast::new(40);
    assert!(voters.has_quorum(&rule));
    assert_eq!(*rule.1.borrow(), [(0..40).collect::<Vec<_>>()]);
}

#[test]
fn the_hard_rule_can_still_fail() {
    let with = |hard| Voters {
        ordinary: flat(vec![1], ()),
        hard: flat(hard, ()),
    };
    assert!(!with(vec![Pair(1)]).has_quorum(&AtLeast::new(1)));
    assert!(with(vec![Pair(1), Pair(2)]).has_quorum(&AtLeast::new(1)));
    assert!(!with(vec![Pair(1), Pair(2)]).has_quorum(&AtLeast::new(2)));
}

#[test]
fn both_forms_iterate_in_key_order() {
    let flat = flat(vec![1, 3, 8], 'a');
    let tree: SmallMap<i32, char> =
        SmallMap::Tree([8, 1, 3].into_iter().map(|key| (key, 'a')).collect());
    assert_eq!(flat.keys().collect::<Vec<_>>(), [&1, &3, &8]);
    assert!(flat.iter().eq(tree.iter()));
}
