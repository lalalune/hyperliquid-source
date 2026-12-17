use std::collections::BTreeMap;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Spot,
    Mark,
    External,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Scalar {
    Usdt,
    Native,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Scalar(Scalar),
    Pair(u64, Kind),
}
pub fn insert(m: &mut BTreeMap<Key, [u64; 4]>, key: Key, val: [u64; 4]) {
    m.insert(key, val);
}
pub fn get(m: &BTreeMap<Key, [u64; 4]>, key: &Key) -> Option<[u64; 4]> {
    m.get(key).copied()
}
pub fn entry(m: &mut BTreeMap<Key, [u64; 4]>, key: Key) -> &mut [u64; 4] {
    m.entry(key).or_default()
}
pub fn remove(m: &mut BTreeMap<Key, [u64; 4]>, key: &Key) {
    m.remove(key);
}
pub fn flat(m: &std::collections::VecDeque<(Key, [u64; 4])>, key: &Key) -> Result<usize, usize> {
    m.binary_search_by(|(k, _)| k.cmp(key))
}
