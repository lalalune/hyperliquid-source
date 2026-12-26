use inner::Row;
use std::collections::VecDeque;
#[unsafe(no_mangle)]
pub fn keep_queue() -> unsafe fn(*mut VecDeque<Row>) {
    std::ptr::drop_in_place::<VecDeque<Row>>
}
#[unsafe(no_mangle)]
pub fn keep_map2() -> unsafe fn(*mut inner::Map<inner::Key, inner::Vote>) {
    std::ptr::drop_in_place::<inner::Map<inner::Key, inner::Vote>>
}
#[cfg(extra)]
#[unsafe(no_mangle)]
pub fn into_map(m: inner::Map<inner::Key, ()>) -> Vec<(inner::Key, ())> {
    match m {
        inner::Map::Ring(r) => r.into_iter().collect(),
        inner::Map::Tree(t) => t.into_iter().collect(),
    }
}
#[cfg(extra)]
#[unsafe(no_mangle)]
pub fn consume(q: VecDeque<Row>) -> VecDeque<Row> {
    if q.is_empty() { VecDeque::new() } else { q }
}
#[cfg(force_tree)]
#[unsafe(no_mangle)]
pub fn keep_tree() -> unsafe fn(*mut std::collections::BTreeMap<inner::Missing, ()>) {
    std::ptr::drop_in_place::<std::collections::BTreeMap<inner::Missing, ()>>
}
