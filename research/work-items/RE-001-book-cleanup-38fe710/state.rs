//! Layout probes for two cleanup paths. The marker types do not identify markets.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{
    collections::{BTreeMap as Tree, VecDeque, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};
#[repr(C)]
struct Content<M>(
    Option<u64>,
    [u64; 4],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u64; 4]>>,
    std::marker::PhantomData<M>,
);
enum Kind<M> {
    Plain(Content<M>),
    More(u64, Content<M>),
}
#[repr(C)]
struct Cell<M>([u64; 11], Kind<M>, u64);
#[repr(C)]
struct Trigger<M>([u64; 11], Content<M>);
type Pending<M> = Map<u64, Cell<M>>;
type Triggers<M> = Map<u64, Trigger<M>>;
struct Book<M>(
    Tree<u64, ()>,
    VecDeque<u64>,
    #[cfg(not(control))] Option<Pending<M>>,
    #[cfg(control)] Pending<M>,
    Triggers<M>,
);
struct First;
struct Second;
#[inline(never)]
fn paths<M>() {
    black_box(drop_in_place::<Book<M>> as *const ());
    black_box(drop_in_place::<Pending<M>> as *const ());
    black_box(drop_in_place::<Triggers<M>> as *const ());
    black_box(drop_in_place::<Tree<u64, ()>> as *const ());
    black_box(IntoIter::<u64, Cell<M>>::next as *const ());
    black_box(IntoIter::<u64, Trigger<M>>::next as *const ());
}
#[inline(never)]
pub fn entry() {
    paths::<First>();
    paths::<Second>();
}

const _: () = {
    #[cfg(not(control))]
    use std::mem::offset_of;
    type Record = Book<First>;
    assert!(size_of::<Cell<First>>() == 216 && size_of::<Trigger<First>>() == 200);
    assert!(size_of::<Record>() == 120 && size_of::<Book<Second>>() == 120);
    #[cfg(not(control))]
    {
        assert!(offset_of!(Record, 0) == 96 && offset_of!(Record, 1) == 0);
        assert!(offset_of!(Record, 2) == 64 && offset_of!(Record, 3) == 32);
        assert!(offset_of!(Book<Second>, 2) == 64 && offset_of!(Book<Second>, 3) == 32);
    }
};
