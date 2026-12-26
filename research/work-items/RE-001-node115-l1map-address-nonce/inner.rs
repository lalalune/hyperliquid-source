use std::collections::{BTreeMap, VecDeque};
pub type Key = [u8; 32];
pub enum Missing {}
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub struct Vote(pub Map<Key, ()>, pub Map<Missing, ()>);
pub type Row = (Key, Vote);
const _: () = assert!(size_of::<Row>() == 96 && std::mem::offset_of!(Row, 1) == 32);
