use alt_state_decode::{
    dex::{Hip3DeployAction, Hip3Schema},
    L1Map, User,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};
type Set = BTreeSet<User>;
type Row = (Hip3DeployAction, Set);
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn consume<I: IntoIterator>(items: I, each: fn(I::Item)) {
    for item in items {
        each(item);
    }
}
#[no_mangle]
pub fn keep() {
    black_box(drop_in_place::<Hip3Schema> as *const ());
    black_box(drop_in_place::<L1Map<Hip3DeployAction, Set>> as *const ());
    black_box(drop_in_place::<L1Map<usize, u64>> as *const ());
    black_box(consume::<BTreeMap<usize, u64>> as *const ());
    black_box(consume::<BTreeMap<Hip3DeployAction, Set>> as *const ());
    black_box(consume::<Set> as *const ());
    black_box(drop_in_place::<Set> as *const ());
    black_box(drop_in_place::<VecDeque<Row>> as *const ());
    black_box(drop_in_place::<Vec<Row>> as *const ());
}
