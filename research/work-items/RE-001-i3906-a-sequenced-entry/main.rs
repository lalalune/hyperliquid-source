#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
#[path = "base/src/l1_map/entry.rs"]
mod l1_map;
#[allow(dead_code)]
mod sequenced_entry;

use l1_map::{Entry, VacantEntry};
use sequenced_entry::{get_or_create, Key, Value};
use std::collections::btree_map;

// Retain other callers so the optimizer sees the shared insertion paths.
#[inline(never)]
pub fn insert(e: Entry<'_, Key, Value>, v: Value) -> &mut Value {
    e.or_insert(v)
}

#[inline(never)]
pub fn vacant(e: VacantEntry<'_, Key, Value>, v: Value) -> &mut Value {
    e.insert(v)
}

#[inline(never)]
pub fn tree(e: btree_map::VacantEntry<'_, Key, Value>, v: Value) -> &mut Value {
    e.insert(v)
}

#[inline(never)]
fn push<T>(d: &mut std::collections::VecDeque<T>, v: T) {
    d.push_back(v)
}

fn main() {
    type Row = (Key, Value);
    use std::collections::VecDeque;
    std::hint::black_box(push::<Row> as fn(&mut VecDeque<Row>, Row));
    std::hint::black_box(VecDeque::<Row>::insert as fn(&mut VecDeque<Row>, usize, Row));
    std::hint::black_box(
        VecDeque::<Row>::insert_mut as fn(&mut VecDeque<Row>, usize, Row) -> &mut Row,
    );
    std::hint::black_box((
        get_or_create as *const (),
        insert as *const (),
        vacant as *const (),
        tree as *const (),
    ));
}
