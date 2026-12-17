use std::collections::{BTreeMap, BTreeSet, VecDeque};
type K = [u8; 20];
type V = [u64; 4];
pub enum Map {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[no_mangle]
pub fn intersect(s: &mut BTreeSet<K>, m: &Map) {
    s.retain(|k| match m {
        Map::Small(d) => d.binary_search_by(|(a, _)| a.cmp(k)).is_ok(),
        Map::Large(t) => t.contains_key(k),
    })
}
fn main() {
    std::hint::black_box(intersect as fn(_, _));
}
