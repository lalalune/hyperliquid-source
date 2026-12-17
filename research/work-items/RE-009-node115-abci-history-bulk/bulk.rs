//! RE-009 #3923. History bulk insertion. Map uses adapted from RE-009-node115-abci-outcome-map-conversions/probe/first.rs.
include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry as View, L1Map};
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
pub fn record(m: &mut L1Map<u64, Entry>, k: u64, v: Entry) {
    if let View::Vacant(e) = m.entry(k) {
        e.insert(v);
    }
}
#[inline(never)]
pub fn promote(d: VecDeque<(u64, Entry)>) -> BTreeMap<u64, Entry> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn demote(d: BTreeMap<u64, Entry>) -> VecDeque<(u64, Entry)> {
    d.into_iter().collect()
}

#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> {
    d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect()
}

#[inline(never)]
pub fn split(tree: &mut BTreeMap<u64, Entry>, k: &u64) -> BTreeMap<u64, Entry> {
    tree.split_off(k)
}
fn main() {
    std::hint::black_box(
        std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<Key, Payload>>
            as unsafe fn(_),
    );
    std::hint::black_box(
        std::collections::btree_map::IntoIter::<Key, Payload>::next as fn(&mut _) -> _,
    );
    std::hint::black_box(BTreeMap::<Address, Value>::clear as fn(&mut _));
    std::hint::black_box(split as fn(_, _) -> _);
    std::hint::black_box(
        std::ptr::drop_in_place::<std::vec::IntoIter<(u64, Entry)>> as unsafe fn(_),
    );
    use std::hint::black_box as b;
    b(record as fn(_, _, _));
    b(std::ptr::drop_in_place::<Vec<(u64, Entry)>> as unsafe fn(_));
    b(std::ptr::drop_in_place::<(u64, Entry)> as unsafe fn(_));
    b(std::ptr::drop_in_place::<Rows> as unsafe fn(_));
    b(std::ptr::drop_in_place::<Entry> as unsafe fn(_));
    b(BTreeMap::<u64, Entry>::pop_first as fn(&mut _) -> _);
    b(BTreeMap::<u64, Entry>::pop_last as fn(&mut _) -> _);
    b(BTreeMap::<u64, Entry>::append as fn(&mut _, &mut _));
    b(promote as fn(_) -> _);
    b(demote as fn(_) -> _);
    b(other_tree as fn(_) -> _);
    b(other_words as fn(_) -> _);
}
