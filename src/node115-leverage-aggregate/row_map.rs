//! A keyed map that keeps its rows in the order node #115 keeps them.
//!
//! The #115 resting-margin index (clearinghouse `+0xa8`) and each user's
//! asset rows are `IndexMap`s: a new key is appended as the last row
//! (0x4483bb0 through 0x3ec9970 / 0x3ec9730) and a removal moves the last
//! row into the gap (0x4718140 for an asset row, 0x4718230 for a user).
//! The field writer 0x4158510 then walks the rows as they lie. This type
//! keeps that row order with a sorted position table for lookups, so it
//! needs no hasher and no dependency. Hash values, bucket layout and
//! capacity are not modelled; none of them reaches the written bytes.
use alloc::{collections::BTreeMap, vec::Vec};
use core::{fmt, ops::Index};

#[derive(Clone)]
pub struct RowMap<K, V> {
    rows: Vec<(K, V)>,
    at: BTreeMap<K, usize>,
}

impl<K, V> Default for RowMap<K, V> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            at: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Clone, V> RowMap<K, V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The rows as they lie, first row first.
    pub fn rows(&self) -> &[(K, V)] {
        &self.rows
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.at.contains_key(key)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.at.get(key).map(|&i| &self.rows[i].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.at.get(key).map(|&i| &mut self.rows[i].1)
    }

    /// Replaces the value of a present key where its row lies, or appends
    /// a new last row.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Some(&i) = self.at.get(&key) {
            return Some(core::mem::replace(&mut self.rows[i].1, value));
        }
        self.at.insert(key.clone(), self.rows.len());
        self.rows.push((key, value));
        None
    }

    /// Removes a row and moves the last row into its place.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let i = self.at.remove(key)?;
        let (_, value) = self.rows.swap_remove(i);
        if let Some((moved, _)) = self.rows.get(i) {
            *self.at.get_mut(moved).expect("every row has a position") = i;
        }
        Some(value)
    }

    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        Entry { map: self, key }
    }

    /// The rows in key order, which is not the order they lie in.
    pub fn by_key(&self) -> impl DoubleEndedIterator<Item = (&K, &V)> + ExactSizeIterator {
        self.at.iter().map(|(k, &i)| (k, &self.rows[i].1))
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&K, &V)> + ExactSizeIterator {
        self.rows.iter().map(|(k, v)| (k, v))
    }

    pub fn iter_mut(
        &mut self,
    ) -> impl DoubleEndedIterator<Item = (&K, &mut V)> + ExactSizeIterator {
        self.rows.iter_mut().map(|(k, v)| (&*k, v))
    }

    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &K> + ExactSizeIterator {
        self.rows.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> + ExactSizeIterator {
        self.rows.iter().map(|(_, v)| v)
    }

    pub fn values_mut(&mut self) -> impl DoubleEndedIterator<Item = &mut V> + ExactSizeIterator {
        self.rows.iter_mut().map(|(_, v)| v)
    }
}

pub struct Entry<'a, K, V> {
    map: &'a mut RowMap<K, V>,
    key: K,
}

impl<'a, K: Ord + Clone, V> Entry<'a, K, V> {
    pub fn or_insert(self, value: V) -> &'a mut V {
        self.or_insert_with(|| value)
    }

    pub fn or_insert_with(self, value: impl FnOnce() -> V) -> &'a mut V {
        let i = match self.map.at.get(&self.key) {
            Some(&i) => i,
            None => {
                // The value first: if `value` panics the map is unchanged.
                let value = value();
                let i = self.map.rows.len();
                self.map.at.insert(self.key.clone(), i);
                self.map.rows.push((self.key, value));
                i
            }
        };
        &mut self.map.rows[i].1
    }

    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        self.or_insert_with(V::default)
    }
}

/// Two maps are equal when they hold the same keys and values. Row order is
/// not part of equality; compare `rows()` to compare it.
impl<K: Ord + Clone, V: PartialEq> PartialEq for RowMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}

impl<K: Ord + Clone, V: Eq> Eq for RowMap<K, V> {}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for RowMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.rows.iter().map(|(k, v)| (k, v)))
            .finish()
    }
}

impl<K: Ord + Clone, V> Index<&K> for RowMap<K, V> {
    type Output = V;

    fn index(&self, key: &K) -> &V {
        self.get(key).expect("no row for this key")
    }
}

impl<K: Ord + Clone, V> Extend<(K, V)> for RowMap<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, rows: I) {
        for (key, value) in rows {
            self.insert(key, value);
        }
    }
}

impl<K: Ord + Clone, V> FromIterator<(K, V)> for RowMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(rows: I) -> Self {
        let mut map = Self::default();
        map.extend(rows);
        map
    }
}

impl<K: Ord + Clone, V, const N: usize> From<[(K, V); N]> for RowMap<K, V> {
    fn from(rows: [(K, V); N]) -> Self {
        rows.into_iter().collect()
    }
}

impl<K, V> IntoIterator for RowMap<K, V> {
    type Item = (K, V);
    type IntoIter = alloc::vec::IntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.rows.into_iter()
    }
}

impl<'a, K, V> IntoIterator for &'a RowMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter =
        core::iter::Map<core::slice::Iter<'a, (K, V)>, fn(&'a (K, V)) -> (&'a K, &'a V)>;

    fn into_iter(self) -> Self::IntoIter {
        fn pair<K, V>(row: &(K, V)) -> (&K, &V) {
            (&row.0, &row.1)
        }
        self.rows
            .iter()
            .map(pair as fn(&'a (K, V)) -> (&'a K, &'a V))
    }
}
