use std::{cmp::Reverse, collections::BinaryHeap};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    time: (i32, u32, u32),
    account: [u8; 20],
    key: u64,
}
#[unsafe(no_mangle)]
pub fn insert(heap: &mut BinaryHeap<Reverse<Entry>>, entry: Entry) {
    heap.push(Reverse(entry));
}
