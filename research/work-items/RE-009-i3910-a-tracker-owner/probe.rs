#![forbid(unsafe_code)]
#![allow(dead_code)]
use node115_base::l1_map::L1Map;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../src/node115-db/src/root_dispatch.rs"]
mod root_dispatch;
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
mod snapshot_root;
#[path = "../../../src/node115-db/src/tracker.rs"]
mod tracker;
#[path = "../../../src/node115-db/src/tracker_name.rs"]
mod tracker_name;
use tracker::Tracker;

#[repr(C)]
struct Row {
    candidate: Option<Payload>,
    entries: L1Map<Payload, Sets>,
}

#[repr(C)]
struct Sets {
    keys32: L1Map<[u8; 32], ()>,
    keys20: L1Map<[u8; 20], ()>,
}

#[repr(u32)]
enum Payload {
    Bytes(Vec<u8>, [u64; 26]),
    List(Vec<Vec<u8>>),
    Nested(L1Map<u64, Vec<u8>>),
    End = 133,
}

fn main() {
    black_box(BTreeMap::<(), Row>::insert as fn(&mut _, _, _) -> _);
    black_box(L1Map::<(), Row>::insert as fn(&mut _, _, _) -> _);
    black_box(
        L1Map::<(), Row>::entry
            as for<'a> fn(&'a mut _, _) -> node115_base::l1_map::Entry<'a, (), Row>,
    );
    black_box(VecDeque::<((), Row)>::insert as fn(&mut _, _, _) -> _);
    black_box(std::ptr::drop_in_place::<Tracker<L1Map<(), Row>>> as *const ());
    black_box(std::ptr::drop_in_place::<L1Map<(), Row>> as *const ());
    black_box(std::ptr::drop_in_place::<Row> as *const ());
    black_box(std::ptr::drop_in_place::<BTreeMap<(), Row>> as *const ());
    black_box(std::ptr::drop_in_place::<VecDeque<((), Row)>> as *const ());
}

#[test]
fn tracker_and_row_layouts() {
    use std::mem::{align_of, offset_of, size_of};
    type Owner = Tracker<L1Map<(), Row>>;
    assert_eq!((size_of::<Owner>(), align_of::<Owner>()), (56, 8));
    assert_eq!(offset_of!(Owner, records), 24);
    assert_eq!(offset_of!(Owner, marker), 56);
    assert_eq!(size_of::<Row>(), 272);
    assert_eq!(offset_of!(Row, entries), 240);
    assert_eq!(size_of::<(Payload, Sets)>(), 304);
}
