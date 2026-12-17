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
pub fn collect(m: BTreeMap<Key, [u64; 4]>) -> Vec<(Key, [u64; 4])> {
    m.into_iter().collect()
}
