// MIT. The caller supplies a dword after the bounded sender.
use std::collections::{BTreeMap, VecDeque};
pub type Key = [u8; 20];

pub struct Subscriber {
    pub tag: [u8; 4],
    pub sender: up::Sender,
}

pub fn collect(rows: VecDeque<(Key, Subscriber)>) -> BTreeMap<Key, Subscriber> {
    rows.into_iter().collect()
}
