use std::collections::{BTreeMap,VecDeque};
pub enum Map<K,V> {
    Small(VecDeque<(K,V)>),
    Large(BTreeMap<K,V>),
}

type Key = [u8; 20];
type WordBlock = [u64; 23];

#[no_mangle]
pub fn member(map: &Map<Key, WordBlock>, key: &Key) -> bool {
    match map {
        Map::Small(rows) => locate(rows, key).is_ok(),
        Map::Large(tree) => tree.contains_key(key),
    }
}

#[inline(never)]
fn locate(rows: &VecDeque<(Key, WordBlock)>, key: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|(k,_)| k.cmp(key))
}

#[no_mangle]
pub fn member_index(rows: &VecDeque<(Key, WordBlock)>, key: &Key) -> Result<usize, usize> {
    locate(rows,key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_and_wrapped_ring() {
        let mut deque = VecDeque::with_capacity(8);
        for i in 0..8 {
            deque.push_back(([i; 20], [0; 23]));
        }
        deque.drain(..4);
        for i in [10, 12, 14, 16] {
            deque.push_back(([i; 20], [0; 23]));
        }
        assert!(!deque.as_slices().1.is_empty());
        let table = Map::Large(deque.iter().copied().collect());
        for i in 0..20 {
            let k = [i; 20];
            let pos = [4, 5, 6, 7, 10, 12, 14, 16].binary_search(&i);
            assert_eq!(member_index(&deque, &k), pos);
            assert_eq!(member(&table, &k), pos.is_ok());
            assert_eq!(member(&Map::Small(deque.clone()), &k), pos.is_ok());
        }
        for empty in [Map::Large(BTreeMap::new()), Map::Small(VecDeque::new())] {
            assert!(!member(&empty, &[0; 20]));
        }
        let mut late = [4; 20];
        late[19] = 5;
        assert!(!member(&Map::Small(deque), &late));
        assert!(!member(&table, &late));
    }
}
