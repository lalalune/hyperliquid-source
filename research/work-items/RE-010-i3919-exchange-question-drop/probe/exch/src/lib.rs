//! MIT. Static node 115 probe for question payload cleanup.
extern crate base;
use std::collections::BTreeSet;
#[repr(transparent)]
pub struct Id(pub u64);
#[repr(C)]
pub struct Question(String, String, u64, BTreeSet<Id>, BTreeSet<u64>);
#[unsafe(no_mangle)]
pub fn dispose() -> unsafe fn(*mut Question) {
    std::ptr::drop_in_place::<Question>
}
#[unsafe(no_mangle)]
pub fn drain(iter: std::collections::btree_set::IntoIter<Id>) {
    drop(iter)
}
const _: () = assert!(size_of::<Question>() == 104);
