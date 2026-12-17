//! Rebuild the consensus caller for comparison with the Foundation map.
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn roots<K: Ord + 'static, V: 'static>() {
    black_box(std::ptr::drop_in_place::<VecDeque<(K, V)>> as *const ());
    black_box(Entry::<'static, K, V>::or_insert as fn(_, _) -> _);
    black_box(OccupiedEntry::<'static, K, V>::remove_entry as fn(_) -> _);
    black_box(L1Map::<K, V>::insert as fn(&mut _, _, _) -> _);
    black_box(L1Map::<K, V>::entry as for<'a> fn(&'a mut _, _) -> Entry<'a, K, V>);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(_, _) -> _);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert_entry as fn(_, _) -> _);
    black_box(BTreeMap::<K, V>::insert as fn(&mut _, _, _) -> _);
    black_box(VecDeque::<(K, V)>::insert as fn(&mut _, _, _) -> _);
    black_box(VecDeque::<(K, V)>::push_back as fn(&mut _, _) -> _);
    black_box(VecDeque::<(K, V)>::push_front as fn(&mut _, _) -> _);
}
use measured::Accumulator;
use metric::Metric;
fn make(name: &String) -> impl FnOnce() -> Accumulator + '_ {
    || measured::init(name)
}
fn retain_closure<F: FnOnce() -> Accumulator>(_: F) {
    black_box(Entry::<'static, Metric, Accumulator>::or_insert_with::<F> as fn(_, _) -> _);
}
pub fn observe(map: &mut L1Map<Metric, Accumulator>, kind: Metric, delta: i64) {
    let name = format!("consensus/{kind}");
    measured::sample(map.entry(kind).or_insert_with(make(&name)), delta);
}
pub fn retain() {
    roots::<Metric, Accumulator>();
    retain_closure(make(&String::new()));
    black_box(observe as fn(&mut _, _, _));
}
