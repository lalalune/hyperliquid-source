use std::collections::{BTreeMap, VecDeque};
type Key = [u8; 20];
#[cfg(feature = "tree-first")]
pub enum Items {
    Tree(BTreeMap<Key, u64>),
    Queue(VecDeque<(Key, u64)>),
}
#[cfg(not(feature = "tree-first"))]
pub enum Items {
    Queue(VecDeque<(Key, u64)>),
    Tree(BTreeMap<Key, u64>),
}
pub enum Payload {
    Key(Key),
    Flag(u8),
    Items(Items),
    Empty,
    Other,
    Byte(u8),
}
#[inline(never)]
pub fn dispose() -> unsafe fn(*mut Payload) {
    std::ptr::drop_in_place::<Payload>
}
#[inline(never)]
pub fn drain(p: std::collections::btree_map::IntoIter<Key, u64>) {
    drop(p);
}
#[inline(never)]
pub fn advance(p: &mut std::collections::btree_map::IntoIter<Key, u64>) -> Option<(Key, u64)> {
    p.next()
}
