//! Flat or tree storage, with the tree tag in the niche of the deque capacity.
//! In a crate of its own, so that growing a `Vec<u64>` is a call through the
//! GOT in the crate that uses it, as in the target.
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::mem::ManuallyDrop;

pub enum Map<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(Tree<K, V>),
}
/// A standard map whose release stays a call, as at 0x393a980.
pub struct Tree<K, V>(ManuallyDrop<BTreeMap<K, V>>);
/// Its iterator, released at 0x393f900.
pub struct Rows<K, V>(ManuallyDrop<btree_map::IntoIter<K, V>>);

#[inline(never)]
pub fn release<K, V>(rows: btree_map::IntoIter<K, V>) {
    drop(rows)
}
impl<K, V> Drop for Tree<K, V> {
    fn drop(&mut self) {
        // SAFETY: the field is not used again after this.
        release(unsafe { ManuallyDrop::take(&mut self.0) }.into_iter())
    }
}
impl<K, V> Drop for Rows<K, V> {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: the field is not used again after this.
        release(unsafe { ManuallyDrop::take(&mut self.0) })
    }
}
impl<K, V> From<BTreeMap<K, V>> for Map<K, V> {
    fn from(tree: BTreeMap<K, V>) -> Self {
        Map::Tree(Tree(ManuallyDrop::new(tree)))
    }
}

pub enum IntoIter<K, V> {
    Flat(vec_deque::IntoIter<(K, V)>),
    Tree(Rows<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            IntoIter::Flat(rows) => rows.next(),
            IntoIter::Tree(rows) => rows.0.next(),
        }
    }
}
impl<K, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    #[inline]
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Map::Flat(rows) => IntoIter::Flat(rows.into_iter()),
            Map::Tree(tree) => {
                let mut tree = ManuallyDrop::new(tree);
                // SAFETY: `tree` is not dropped, so the map moves out once.
                let rows = unsafe { ManuallyDrop::take(&mut tree.0) }.into_iter();
                IntoIter::Tree(Rows(ManuallyDrop::new(rows)))
            }
        }
    }
}

pub enum Iter<'a, K, V> {
    Flat(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        match self {
            Iter::Flat(rows) => rows.next().map(|(key, value)| (key, value)),
            Iter::Tree(rows) => rows.next(),
        }
    }
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    fn find(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        rows.binary_search_by(|row| row.0.cmp(key))
    }
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Map::Flat(rows) => match Self::find(rows, key) {
                Ok(at) => rows.get(at).map(|row| &row.1),
                Err(_) => None,
            },
            Map::Tree(tree) => tree.0.get(key),
        }
    }
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Map::Flat(rows) => Iter::Flat(rows.iter()),
            Map::Tree(tree) => Iter::Tree(tree.0.iter()),
        }
    }
    #[inline]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        match self {
            Map::Flat(rows) => rows.len(),
            Map::Tree(tree) => tree.0.len(),
        }
    }
    /// Small trees become flat again, as in the other maps of the target.
    #[inline(never)]
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let value = match self {
            Map::Flat(rows) => match Self::find(rows, key) {
                Ok(at) => rows.remove(at).map(|row| row.1),
                Err(_) => None,
            },
            Map::Tree(tree) => tree.0.remove(key),
        };
        if let Map::Tree(tree) = self {
            if tree.0.len() < 32 {
                let rows = std::mem::take(&mut *tree.0);
                *self = Map::Flat(rows.into_iter().collect());
            }
        }
        value
    }
    /// Keeps the rows below `key` and returns the others. The node calls
    /// 0x3cecbf0 here.
    #[inline(never)]
    pub fn split_off(&mut self, key: &K) -> Self {
        match self {
            Map::Flat(rows) => {
                let at = Self::find(rows, key).unwrap_or_else(|at| at);
                Map::Flat(rows.split_off(at))
            }
            Map::Tree(tree) => tree.0.split_off(key).into(),
        }
    }
}

/// The instance of `RawVec<u64>::grow_one` that users of this crate share.
pub fn push(list: &mut Vec<u64>, value: u64) {
    list.push(value)
}
