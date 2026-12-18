// Layout witnesses for the two ownership paths in the duplicate-key case.
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place;

type Hybrid<T> = Result<VecDeque<T>, BTreeMap<T, ()>>;
type Row = (Hybrid<[usize; 4]>, Hybrid<()>);
type Val = (Result<VecDeque<Row>, BTreeMap<(), Row>>, u64);
const _: () = assert!(size_of::<Row>() == 64 && size_of::<(u64, Val)>() == 48);

#[inline(never)]
pub fn build(input: Vec<(u64, Val)>) -> BTreeMap<u64, Val> {
    input.into_iter().collect()
}

fn main() {
    std::hint::black_box((
        build as fn(_) -> _,
        drop_in_place::<std::collections::btree_map::IntoIter<(), Row>> as unsafe fn(*mut _),
        drop_in_place::<VecDeque<Row>> as unsafe fn(*mut _),
    ));
}
