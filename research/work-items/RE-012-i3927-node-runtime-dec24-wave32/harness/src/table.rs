//! Stand-ins for the state and its table.
use std::{
    collections::{btree_set, BTreeMap, BTreeSet, VecDeque},
    mem::{offset_of, size_of},
    net::Ipv4Addr,
};

pub type Key = [u8; 20];
#[repr(C)]
pub struct Row {
    a: [u64; 7],
    pub ip: Ipv4Addr,
    b: [u64; 3],
}
#[repr(C)]
pub struct Entry {
    key: Key,
    row: Row,
}
/// A sorted deque while small, a tree when large.
pub enum Table {
    Small(VecDeque<Entry>),
    Large(BTreeMap<Key, Row>),
}
impl Table {
    #[inline]
    pub fn get(&self, key: &Key) -> Option<&Row> {
        match self {
            Table::Small(d) => index(d, key).ok().and_then(|i| d.get(i)).map(|e| &e.row),
            Table::Large(t) => t.get(key),
        }
    }
}
/// The deque's binary search. It stays a call, as in the node.
#[inline(never)]
pub fn index(d: &VecDeque<Entry>, key: &Key) -> Result<usize, usize> {
    d.binary_search_by(|e| e.key.cmp(key))
}
#[repr(C)]
pub struct State {
    skip: [u64; 26],
    pub table: Table,
}
const _: () = assert!(size_of::<Row>() == 0x58 && offset_of!(Row, ip) == 0x38);
const _: () = assert!(size_of::<Entry>() == 0x70 && offset_of!(Entry, row) == 0x18);
const _: () = assert!(offset_of!(State, table) == 0xd0 && size_of::<Keys>() == 0x48);

/// The set's iterator in a wrapper whose `next` stays a call. In the node that call goes to the iterator itself.
pub struct Keys<'a>(btree_set::Iter<'a, Key>);
impl<'a> Keys<'a> {
    #[inline]
    pub fn new(keys: &'a BTreeSet<Key>) -> Self {
        Keys(keys.iter())
    }
}
impl<'a> Iterator for Keys<'a> {
    type Item = &'a Key;
    #[inline(never)]
    fn next(&mut self) -> Option<&'a Key> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
