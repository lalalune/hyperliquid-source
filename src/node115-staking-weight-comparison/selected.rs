//! Physical lookup alternatives for #115 0x4351520.
use super::Key;
use alloc::collections::{BTreeMap, VecDeque, btree_set};

/// Flat rows must be strictly increasing by key in logical deque order.
pub enum WeightIndex {
    Flat(VecDeque<(Key, u64)>),
    Tree(BTreeMap<Key, u64>),
}

#[repr(C)]
pub struct Selection<'a> {
    pub keys: btree_set::Iter<'a, Key>,
    pub weights: &'a WeightIndex,
}

#[inline(never)]
fn advance<'a>(keys: &mut btree_set::Iter<'a, Key>) -> Option<&'a Key> {
    keys.next()
}

#[inline(never)]
fn locate(rows: &VecDeque<(Key, u64)>, key: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|(candidate, _)| candidate.cmp(key))
}

/// Consume through the first overflowing hit, leaving subsequent keys unread.
#[inline(never)]
pub fn selected_weight(input: &mut Selection<'_>) -> Option<u64> {
    let index = input.weights;
    let mut total = 0u64;
    while let Some(key) = advance(&mut input.keys) {
        let weight = match index {
            WeightIndex::Tree(map) => map.get(key),
            WeightIndex::Flat(rows) => locate(rows, key)
                .ok()
                .and_then(|slot| rows.get(slot))
                .map(|(_, weight)| weight),
        };
        if let Some(value) = weight {
            total = total.checked_add(*value)?;
        }
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;

    fn key(i: u8) -> Key {
        let mut bytes = [0; 32];
        bytes[31] = i;
        bytes
    }

    #[test]
    fn every_split_and_gap() {
        for head in 0..16 {
            let mut rows = VecDeque::with_capacity(16);
            rows.extend((0..16).map(|_| (key(0), 0)));
            for _ in 0..head {
                rows.pop_front();
            }
            rows.truncate(1);
            rows[0] = (key(2), 1);
            rows.extend((2..=16).map(|i| (key(i * 2), u64::from(i))));
            assert_eq!(rows.as_slices().1.len(), head);
            let flat = WeightIndex::Flat(rows.clone());
            let tree = WeightIndex::Tree(rows.iter().copied().collect());
            for i in 1..=33 {
                let keys = BTreeSet::from([key(i)]);
                let expected = if i % 2 == 0 { u64::from(i / 2) } else { 0 };
                for weights in [&flat, &tree] {
                    let mut input = Selection {
                        keys: keys.iter(),
                        weights,
                    };
                    assert_eq!(selected_weight(&mut input), Some(expected));
                    assert_eq!(selected_weight(&mut input), Some(0));
                }
            }
        }
    }

    #[test]
    fn overflow_consumes_only_through_the_failing_hit() {
        let keys = BTreeSet::from([key(1), key(2), key(3), key(4)]);
        let rows = [(key(1), u64::MAX), (key(3), 1), (key(4), 9)];
        for weights in [
            WeightIndex::Flat(rows.into()),
            WeightIndex::Tree(rows.into()),
        ] {
            let mut input = Selection {
                keys: keys.iter(),
                weights: &weights,
            };
            assert_eq!(selected_weight(&mut input), None);
            assert_eq!(selected_weight(&mut input), Some(9));
        }
    }
}
