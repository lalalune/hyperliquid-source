// RE-009, node #115. Layout representatives, not recovered source names.
include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
use std::collections::{BTreeMap, VecDeque, btree_map::IntoIter};
use std::hint::black_box;
use std::ptr::drop_in_place;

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

fn main() {
    black_box(drop_in_place::<(u64, Entry)> as unsafe fn(_));
    black_box(drop_in_place::<Vec<(u64, Entry)>> as unsafe fn(_));
    black_box(drop_in_place::<[(u64, Entry)]> as unsafe fn(_));

    black_box(BTreeMap::<Address, Value>::clear as fn(&mut _));
    black_box(drop_in_place::<Rows> as unsafe fn(_));
    // Keep the consuming iterator's destruction independently reachable.
    black_box(drop_in_place::<IntoIter<Key, Payload>> as unsafe fn(_));
    black_box(IntoIter::<Key, Payload>::next as fn(&mut _) -> _);
}
