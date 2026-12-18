//! MIT. The action comparator is an opaque boundary.
use std::{
    cmp::Ordering,
    collections::{BTreeSet, VecDeque},
};
#[repr(u64)]
pub enum Tag {
    First,
    Last = 133,
}
#[repr(C)]
pub struct Action(Tag, [u64; 29]);
pub enum Set<T> {
    Small(VecDeque<T>),
    Large(BTreeSet<T>),
}
pub struct Group(pub Set<[u8; 32]>, pub Set<[u8; 20]>);
#[inline(never)]
fn compare(query: &Action, stored: &Action) -> Ordering {
    std::hint::black_box((query, stored));
    std::hint::black_box(Ordering::Equal)
}
#[unsafe(no_mangle)]
pub fn search(v: &VecDeque<(Action, Group)>, key: &Action) -> Result<usize, usize> {
    v.binary_search_by(|(k, _)| compare(key, k))
}
