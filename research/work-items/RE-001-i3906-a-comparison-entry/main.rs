#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "base/src/l1_map/entry.rs"]
mod l1_map;
use entry_probe::{margin_resolver, margin_tiers, position_summary};
mod comparison_entry;
mod margin_comparison;
use l1_map::{Entry, VacantEntry};
use margin_comparison::{compare_leverage, LeverageRelation as Value};
use margin_resolver::{resolve, Resolved, Store};
use std::collections::btree_map;
type Key = u32;
#[inline(never)]
fn cache<'a>(
    e: Entry<'a, Key, Value>,
    store: &Store,
    id: u32,
    table: &Resolved<'_>,
) -> &'a mut Value {
    comparison_entry::get_or_compare(e, store, id, table)
}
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
        cache as *const (),
        insert as *const (),
        vacant as *const (),
        tree as *const (),
    ));
}

impl<'s> comparison_entry::TableStore<'s> for Store {
    type Table = Resolved<'s>;
    type Relation = Value;
    #[inline]
    fn resolve(&'s self, id: u32) -> Resolved<'s> {
        resolve(self, id)
    }
    #[inline]
    fn compare(left: &Resolved<'s>, right: &Resolved<'s>) -> Value {
        compare_leverage(left, right)
    }
}
