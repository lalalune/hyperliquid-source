//! #115 RE-009 / #3910. Probe copied Storage and info-api types without running a node.
#![forbid(unsafe_code)]
extern crate jem_shim;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
pub mod response;
pub mod save_l4_snapshots;
pub mod snapshot;
use save_l4_snapshots::{BookRows, OrderRow};
use snapshot::Record;
use std::{
    collections::{BTreeMap, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};

#[repr(C)]
pub struct Wide(pub Record, pub u64);

type Out200 = OrderRow<[u64; 3], Record>;
type Out208 = OrderRow<[u64; 3], Wide>;
fn retain<T>(value: unsafe fn(*mut T)) {
    black_box(value);
}

fn main() {
    // The L4 producers call distinct insertion paths for their row sizes.
    black_box(BTreeMap::<String, BookRows<Out208>>::insert as fn(_, _, _) -> _);
    black_box(BTreeMap::<String, BookRows<Out200>>::insert as fn(_, _, _) -> _);
    retain(drop_in_place::<Record>);
    retain(drop_in_place::<Vec<Out208>>);
    retain(drop_in_place::<Vec<Out200>>);
    retain(drop_in_place::<BookRows<Out208>>);
    retain(drop_in_place::<BookRows<Out200>>);
    retain(drop_in_place::<IntoIter<String, BookRows<Out208>>>);
    retain(drop_in_place::<IntoIter<String, BookRows<Out200>>>);
}
