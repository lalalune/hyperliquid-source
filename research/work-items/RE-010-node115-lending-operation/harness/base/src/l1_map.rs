//! The ring-or-tree map of the base crate, reduced to what is called here.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Entry<'a, K, V> { pub map: &'a mut L1Map<K, V>, pub key: K, pub at: Option<usize> }
impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self { Self::Small(rows) => rows.binary_search_by(|(k, _)| k.cmp(key)).is_ok(), Self::Large(rows) => rows.contains_key(key) }
    }
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => { let at = rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?; rows.get(at).map(|(_, v)| v) }
            Self::Large(rows) => rows.get(key),
        }
    }
    /// 0x3cd49f0, only the signature.
    #[inline(never)]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> { if black_box(false) { panic!() } black_box(&key); let at = black_box(None); Entry { map: self, key, at } }
}
impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    /// 0x3f18080, only the signature.
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        if black_box(false) { panic!() }
        if black_box(self.at).is_none() { if let L1Map::Small(rows) = &mut *self.map { rows.push_back((self.key, V::default())); } }
        match self.map { L1Map::Small(rows) => &mut rows[0].1, L1Map::Large(_) => panic!() }
    }
}
