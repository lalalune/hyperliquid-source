#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::sync::Arc;
type Id = [u8; 32];
#[repr(C)]
pub struct State {
    header: [u64; 2],
    group: Group,
}
pub struct Group {
    shared: Arc<Vec<u8>>,
    items: Batch,
    tail: u64,
}
struct Batch {
    items: Vec<Row>,
    tail: [u64; 4],
}
#[repr(C)]
pub struct Row {
    header: [u64; 2],
    payload: Payload,
}
pub struct Payload {
    rows: Vec<Payload>,
    extra: [u64; 40],
}
const _: () = assert!(size_of::<State>() == 88 && size_of::<Id>() == 32);
type M = L1Map<Id, State>;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn retain() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<Group> as *const ());
    black_box(drop_in_place::<Vec<Row>> as *const ());
    black_box(drop_in_place::<Payload> as *const ());
}
pub fn init(m: &mut M, k: Id, v: State) {
    m.insert(k, v);
}
pub fn discard(m: &mut M, k: &Id) {
    drop(m.remove(k))
}
pub fn consume(m: &mut M, k: &Id, f: fn(State)) {
    if let Some(item) = m.remove(k) {
        f(item)
    }
}
#[cfg(not(control))]
pub fn groups(gs: Vec<Group>) {
    drop(gs)
}
#[cfg(not(control))]
pub fn rows(rs: Vec<Row>) {
    drop(rs)
}
#[cfg(not(control))]
pub fn replace(g: &mut Group, v: Group) {
    *g = v;
}
// The nested cleanup shape follows RE-001-node115-foundation-map-owned.
// Payload models the stride and a fallible destructor only.
const _: () = {
    assert!(size_of::<Row>() == 360 && std::mem::offset_of!(Row, payload) == 16);
    assert!(size_of::<Group>() == 72 && std::mem::offset_of!(Group, shared) == 56);
    assert!(std::mem::offset_of!(Group, items) == 0);
    assert!(std::mem::offset_of!(State, group) == 16);
};

#[cfg(drop_roots)]
pub fn release(x: Group) {
    drop(x)
}

#[cfg(drop_roots)]
pub fn release2(x: Vec<Group>) {
    drop(x)
}
