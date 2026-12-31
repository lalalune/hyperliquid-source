use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
#[cfg(not(test))]
mod allocator;
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct IntoIter<K, V>(Forms<K, V>);
enum Forms<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Forms::Small(rows) => rows.next(),
            Forms::Large(rows) => rows.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Forms::Small(rows) => rows.size_hint(),
            Forms::Large(rows) => rows.size_hint(),
        }
    }
}
impl<K, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        IntoIter(match self {
            Self::Small(rows) => Forms::Small(rows.into_iter()),
            Self::Large(rows) => Forms::Large(rows.into_iter()),
        })
    }
}
#[derive(Copy, Clone, PartialOrd, Ord, PartialEq, Eq)]
pub struct Address([u8; 20]);
#[inline(never)]
pub fn adjust(
    weights: Map<Address, u64>,
    members: &BTreeSet<Address>,
    haircut: u64,
) -> Vec<(Address, u64)> {
    weights
        .into_iter()
        .map(|(key, w)| {
            let weight = if members.contains(&key) {
                w.saturating_sub(haircut)
            } else {
                w.saturating_mul(3)
            };
            (key, weight)
        })
        .collect()
}
#[cfg(not(test))]
fn main() {
    std::hint::black_box(adjust as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(i: u16) -> Address {
        let mut a = [0; 20];
        a[18..].copy_from_slice(&i.to_be_bytes());
        Address(a)
    }

    fn check(input: Map<Address, u64>, members: &[u16], haircut: u64, expected: &[(u16, u64)]) {
        let set = members.iter().copied().map(address).collect();
        let result = adjust(input, &set, haircut);
        assert_eq!(result.len(), expected.len());
        for ((key, value), (k, v)) in result.iter().zip(expected) {
            assert_eq!(key.0, address(*k).0);
            assert_eq!(*value, *v);
        }
    }

    #[test]
    fn empty() {
        check(Map::Small(VecDeque::new()), &[8], 1, &[]);
        check(Map::Large(BTreeMap::new()), &[], u64::MAX, &[]);
    }

    #[test]
    fn boundary_rows() {
        let q = u64::MAX / 3;
        let rows = [
            (1, 0),
            (2, 99),
            (3, 100),
            (4, 101),
            (5, q - 1),
            (6, q),
            (7, q + 1),
            (8, u64::MAX),
        ];
        let expected = [
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 1),
            (5, u64::MAX - 3),
            (6, u64::MAX),
            (7, u64::MAX),
            (8, u64::MAX - 100),
        ];
        let pairs = rows.map(|(i, v)| (address(i), v));
        check(Map::Small(pairs.into()), &[2, 3, 4, 8, 9], 100, &expected);
        check(
            Map::Large(pairs.into_iter().collect()),
            &[2, 3, 4, 8, 9],
            100,
            &expected,
        );
    }

    #[test]
    fn wrapped_rows_keep_order() {
        let mut ring = VecDeque::with_capacity(8);
        for i in 0..8 {
            ring.push_back((address(i), 12));
        }
        for _ in 0..6 {
            ring.pop_front();
        }
        for i in 8..12 {
            ring.push_back((address(i), 2));
        }
        assert!(!ring.as_slices().1.is_empty());
        check(
            Map::Small(ring),
            &[6, 9, 10],
            8,
            &[(6, 4), (7, 36), (8, 6), (9, 0), (10, 0), (11, 6)],
        );
    }

    #[test]
    fn multilevel_tree() {
        let members: Vec<_> = (0..500).step_by(2).collect();
        let tree = (0..500).rev().map(|i| (address(i), u64::MAX)).collect();
        let expected: Vec<_> = (0..500)
            .map(|i| (i, if i % 2 == 0 { 0 } else { u64::MAX }))
            .collect();
        check(Map::Large(tree), &members, u64::MAX, &expected);
    }
}
