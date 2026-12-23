use crate::{
    l1_map::{Iter, L1Map},
    quorum_policy::selected_weight_exceeds_two_thirds,
};
use std::collections::BTreeSet;
type Address = [u8; 20];
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Never {}
type Stamp = [u32; 3];
pub struct Votes(L1Map<Address, Stamp>, L1Map<Never, Stamp>);
fn keys<K: Copy + Ord>(m: &L1Map<K, Stamp>) -> BTreeSet<K> {
    match m {
        L1Map::Small(d) => Iter::Small(d.iter()),
        L1Map::Large(t) => Iter::Large(t.iter()),
    }
    .map(|(k, _)| *k)
    .collect()
}
#[inline(never)]
pub fn quorum(v: &Votes, w: &L1Map<Address, u64>) -> bool {
    selected_weight_exceeds_two_thirds(w, &keys(&v.0)) && keys(&v.1).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threshold_and_carries() {
        let mut votes = Votes(L1Map::default(), L1Map::Large(Default::default()));
        let mut weights = L1Map::default();
        for i in 1..=3 {
            weights.insert([i; 20], 1);
        }
        for i in [1, 2, 2, 4] {
            votes.0.insert([i; 20], [i as u32; 3]);
        }
        assert!(!quorum(&votes, &weights));
        votes.0.insert([3; 20], [0; 3]);
        assert!(quorum(&votes, &weights));
        weights.insert([1; 20], u64::MAX - 2);
        assert!(quorum(&votes, &weights));
        weights.insert([1; 20], u64::MAX - 1);
        assert!(!quorum(&votes, &weights));
    }
    #[test]
    fn two_trees() {
        let mut votes = Votes(L1Map::Large(Default::default()), L1Map::default());
        let mut weights = L1Map::Large(Default::default());
        for i in 0..150 {
            weights.insert([i; 20], 2);
        }
        for i in (0..100).rev() {
            votes.0.insert([i; 20], [0; 3]);
        }
        assert!(!quorum(&votes, &weights));
        votes.0.insert([100; 20], [0; 3]);
        assert!(quorum(&votes, &weights));
    }
}
