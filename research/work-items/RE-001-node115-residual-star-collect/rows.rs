use std::collections::{BTreeMap, VecDeque};
pub enum Hybrid<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Hybrid<K, V> {
    fn from_sorted(entries: Vec<(K, V)>) -> Self {
        if entries.len() > 64 {
            Self::Tree(entries.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            Self::Ring(ring)
        }
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for Hybrid<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut entries: Vec<_> = iter.into_iter().collect();
        sort_rows(&mut entries);
        entries.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted(entries)
    }
}
#[inline(never)]
// Force an upstream instantiation of the same string-key sort.
#[cfg(shared)]
pub fn shared_sort(
    entries: Vec<(String, Option<(bool, u8)>)>,
) -> Hybrid<String, Option<(bool, u8)>> {
    let mut entries = entries;
    sort_rows(&mut entries);
    Hybrid::Ring(entries.into())
}
#[inline]
fn sort_rows<K: Ord, V>(entries: &mut [(K, V)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
