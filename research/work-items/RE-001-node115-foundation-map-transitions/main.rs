#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(control)]
mod rows;
use rows::{Key, Status, Subscriber};
use std::collections::{BTreeMap, VecDeque};

#[inline(never)]
fn promote<V>(rows: VecDeque<(Key,V)>) -> BTreeMap<Key,V> {
    rows.into_iter().collect()
}
#[inline(never)]
fn demote(rows: BTreeMap<Key, Status>) -> VecDeque<(Key, Status)> {
    rows.into_iter().collect()
}
fn main() {
    use std::hint::black_box;
    black_box(demote as *const ());
    black_box(promote::<Status> as *const ());
    black_box(promote::<Subscriber> as *const ());
}
