// RE-009, node #115. Layout representatives, not recovered source names.
include!("alloc.rs");
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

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

mod l1_map;
fn main() {
    black_box(l1_map::L1Map::<u64, Entry>::insert as fn(_, _, _) -> _);
}
