use std::cmp::Ordering;
use std::collections::{BTreeSet, btree_set::Iter};

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct NameAndDescription(String, String);

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct OutcomeSettlement {
    outcome: u64,
    settle_fraction: String,
    details: String,
    name_and_description: NameAndDescription,
    side_names: [String; 2],
}

pub fn compare_element(a: &OutcomeSettlement, b: &OutcomeSettlement) -> Ordering {
    a.cmp(b)
}

#[cfg(not(equality))]
pub fn compare_sets(a: &BTreeSet<OutcomeSettlement>, b: &BTreeSet<OutcomeSettlement>) -> Ordering {
    a.cmp(b)
}

pub fn equal(a: Iter<OutcomeSettlement>, b: Iter<OutcomeSettlement>) -> bool {
    a.eq(b)
}

#[cfg(not(equality))]
pub fn compare_iters(a: Iter<OutcomeSettlement>, b: Iter<OutcomeSettlement>) -> Ordering {
    a.cmp(b)
}

#[cfg(equality)]
pub fn set_eq(a: &BTreeSet<OutcomeSettlement>, b: &BTreeSet<OutcomeSettlement>) -> bool {
    a == b
}

#[cfg(equality)]
pub fn insert(set: &mut BTreeSet<OutcomeSettlement>, item: OutcomeSettlement) -> bool {
    set.insert(item)
}
