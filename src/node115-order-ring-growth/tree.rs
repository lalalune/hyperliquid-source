//! Tree form of the level map at 0x4de02ef.
use crate::flat::Key;
use alloc::collections::BTreeMap;
use core::cmp::Ordering;

pub type Tree = BTreeMap<Key, u64>;

impl Ord for Key {
    fn cmp(&self, other: &Self) -> Ordering {
        other.1.cmp(&self.1).then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Return the removed payload, including zero, or None on a miss.
#[inline(never)]
pub fn remove(tree: &mut Tree, key: &Key) -> Option<u64> {
    tree.remove(key)
}

#[test]
fn remove_across_levels() {
    let mut tree = Tree::new();
    for i in 0..1024 {
        tree.insert(Key(u64::MAX - i, (i % 4) as u32), i);
    }
    for i in (0..1024).map(|n| n * 313 % 1024) {
        let key = Key(u64::MAX - i, (i % 4) as u32);
        assert_eq!(remove(&mut tree, &key), Some(i));
        assert_eq!(remove(&mut tree, &key), None);
    }
    assert!(tree.is_empty());
}
