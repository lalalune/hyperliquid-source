//! RE-008 #115 collector input probe. Values stand in for opaque storage.
//! Only the tree iterator is compared as a complete machine-code body.
use std::collections::{btree_map, vec_deque, BTreeSet};
pub type Key = [u8; 20];
pub type Value = [u64; 9];
#[repr(C)]
pub struct Row(pub Key, pub Value);
type Tree<'a> = btree_map::Iter<'a, Key, Value>;
pub enum Keys<'a> {
    Ring(vec_deque::Iter<'a, Row>),
    Tree(Tree<'a>),
}
impl Iterator for Keys<'_> {
    type Item = Key;
    fn next(&mut self) -> Option<Key> {
        match self {
            Self::Ring(it) => it.next().map(|r| r.0),
            Self::Tree(it) => it.next().map(|(k, _)| *k),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
#[no_mangle]
pub fn collect_keys(keys: Keys<'_>) -> BTreeSet<Key> {
    keys.collect()
}
#[no_mangle]
pub fn advance<'a>() -> fn(&mut Tree<'a>) -> Option<(&'a Key, &'a Value)> {
    Tree::next
}
const _: () = assert!(std::mem::size_of::<Row>() == 96 && std::mem::size_of::<Keys>() == 72);
#[test]
fn projection() {
    use std::collections::{BTreeMap, VecDeque};
    for n in [0usize, 1, 2, 11, 12, 20, 21, 256, 1024] {
        let mut ring = VecDeque::with_capacity(n);
        let mut tree = BTreeMap::new();
        for i in 0..n {
            let mut k = [0x80; 20];
            k[16..].copy_from_slice(&(i as u32).to_be_bytes());
            ring.push_back(Row(k, [i as u64; 9]));
            tree.insert(k, [!(i as u64); 9]);
        }
        for _ in 0..n / 2 {
            let row = ring.pop_front().unwrap();
            ring.push_back(row);
        }
        if n > 1 {
            assert!(!ring.as_slices().1.is_empty())
        }
        let expected: BTreeSet<_> = ring.iter().map(|r| r.0).collect();
        assert_eq!(expected.len(), n);
        let mut cursor = tree.iter();
        let step = advance();
        for (i, k) in expected.iter().enumerate() {
            assert_eq!(cursor.len(), n - i);
            let (key, value) = step(&mut cursor).unwrap();
            assert_eq!(key, k);
            assert_eq!(*value, [!(i as u64); 9]);
        }
        assert_eq!(step(&mut cursor), None);
        assert_eq!(step(&mut cursor), None);
        assert_eq!(collect_keys(Keys::Tree(tree.iter())), expected);
        assert_eq!(collect_keys(Keys::Ring(ring.iter())), expected);
        if n > 0 {
            ring.push_back(Row(ring[0].0, [42; 9]));
            assert_eq!(collect_keys(Keys::Ring(ring.iter())), expected);
        }
    }
}
