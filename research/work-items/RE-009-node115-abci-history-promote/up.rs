#![crate_type = "lib"]
use std::collections::{BTreeMap, VecDeque};

type Address = [u8; 20];
type Value = [u64; 2];
type Key = Address;
type Payload = ();

pub enum Rows {
    Compact(VecDeque<(Address, Value)>),
    Tree(BTreeMap<Address, Value>),
}

pub struct Entry {
    pub marker: Option<u64>,
    pub rows: Rows,
    pub members: BTreeMap<Key, Payload>,
}

#[inline(never)]
pub fn push(q: &mut VecDeque<(u64, Entry)>, v: (u64, Entry)) {
    q.push_back(v)
}
#[inline(never)]
pub fn build(v: VecDeque<(u64, Entry)>) -> BTreeMap<u64, Entry> {
    v.into_iter().collect()
}
