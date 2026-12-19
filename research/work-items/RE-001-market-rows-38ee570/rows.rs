#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{
    collections::{BTreeMap as Tree, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};
type User = [u8; 20];
#[repr(C)]
struct Content(
    Option<u64>,
    [u64; 4],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u64; 4]>>,
);
enum Kind {
    Plain(Content),
    More(u64, Content),
}
#[repr(C)]
struct Cell<M>([u64; 11], Kind, u64, std::marker::PhantomData<M>);
struct Fields<M>(Tree<u64, ()>, VecDeque<u64>, Map<u64, Cell<M>>);
type Rows<M> = Map<User, Value<M>>;
#[cfg(not(wrapped))]
type Value<M> = Fields<M>;
#[cfg(wrapped)]
#[repr(transparent)]
struct Value<M>(std::mem::ManuallyDrop<Fields<M>>);
#[cfg(wrapped)]
impl<M> Drop for Value<M> {
    #[inline(never)]
    fn drop(&mut self) {
        // Sole owner, dropped once by this destructor.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
struct First;
struct Second;
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
fn paths<M>() {
    black_box(drop_in_place::<Rows<M>> as *const ());
}
fn main() {
    paths::<First>();
    paths::<Second>();
}
const _: () = {
    assert!(size_of::<Value<First>>() == 88);
    assert!(size_of::<(User, Value<First>)>() == 112);
};
