use std::collections::{BTreeMap, VecDeque};
pub enum Map<V> { Small(VecDeque<(usize, V)>), Large(BTreeMap<usize, V>) }
#[inline(never)]
pub fn search<V>(rows: &VecDeque<(usize, V)>, key: &usize) -> Result<usize, usize> { rows.binary_search_by(|r| r.0.cmp(key)) }
impl<V> Map<V> {
    pub fn get(&self, key: &usize) -> Option<&V> { match self { Self::Small(d) => search(d, key).ok().and_then(|i| d.get(i).map(|r| &r.1)), Self::Large(t) => t.get(key) } }
}
