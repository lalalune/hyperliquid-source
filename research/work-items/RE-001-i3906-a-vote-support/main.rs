#![allow(dead_code, non_camel_case_types)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod action;
#[path = "base/src/l1_map/entry.rs"]
mod entry;
#[path = "../../../research/work-items/RE-001-node115-alt-vote-ordering/src/l1_map.rs"]
mod ordered;
use action::VoteGlobalAction as Key;
mod l1_map {
    pub use crate::entry::L1Map;
}
mod vote_support;
use entry::{Entry, VacantEntry};
use vote_support::VoteSupport as Value;
#[inline(never)]
pub fn create(e: Entry<'_, Key, Value>) -> &mut Value {
    e.or_default()
}
#[inline(never)]
pub fn insert(e: Entry<'_, Key, Value>, v: Value) -> &mut Value {
    e.or_insert(v)
}
#[inline(never)]
pub fn vacant(e: VacantEntry<'_, Key, Value>, v: Value) -> &mut Value {
    e.insert(v)
}
fn main() {
    std::hint::black_box((
        create as *const (),
        insert as *const (),
        vacant as *const (),
    ));
}
