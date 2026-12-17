//! MIT: independently authored concrete history destructor build context.
include!("../RE-009-node115-abci-history-split-off/probe/alloc.rs");
use std::collections::BTreeMap;
#[unsafe(no_mangle)]
pub fn discard(m: BTreeMap<u64,[u8;32]>) { drop(m); }
#[unsafe(no_mangle)]
pub fn consume(m: BTreeMap<u64,[u8;32]>) -> Vec<(u64,[u8;32])> { m.into_iter().collect() }
fn main() {
use std::collections::btree_map::IntoIter;
std::hint::black_box(core::ptr::drop_in_place::<BTreeMap<u64,[u8;32]>> as unsafe fn(*mut BTreeMap<u64,[u8;32]>));
std::hint::black_box(core::ptr::drop_in_place::<IntoIter<u64,[u8;32]>> as unsafe fn(*mut IntoIter<u64,[u8;32]>));
std::hint::black_box(IntoIter::<u64,[u8;32]>::next as fn(&mut IntoIter<u64,[u8;32]>)->Option<(u64,[u8;32])>);
std::hint::black_box(IntoIter::<u64,[u8;32]>::next_back as fn(&mut IntoIter<u64,[u8;32]>)->Option<(u64,[u8;32])>);
}
#[cfg(test)]
#[path="cases.rs"]
mod cases;
