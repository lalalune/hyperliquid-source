use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
pub enum Map<K, V> {
    Short(VecDeque<(K, V)>),
    Long(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Short(vec_deque::Iter<'a, (K, V)>),
    Long(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Short(s) => s.next().map(|(k, v)| (k, v)),
            Self::Long(t) => t.next(),
        }
    }
}
impl<K, V> Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Short(s) => Iter::Short(s.iter()),
            Self::Long(t) => Iter::Long(t.iter()),
        }
    }
}
