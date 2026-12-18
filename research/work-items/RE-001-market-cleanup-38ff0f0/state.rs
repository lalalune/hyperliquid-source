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
struct Value<M>(Tree<u64, ()>, VecDeque<u64>, Map<u64, Cell<M>>);
type Rows<M> = Map<User, Value<M>>;
type Seq<K, V> = indexmap::IndexMap<K, V>;
type Fast<K, V> = indexmap::IndexMap<
    K,
    V,
    std::hash::BuildHasherDefault<std::collections::hash_map::DefaultHasher>,
>;
type Cloid = [u8; 16];
struct Track(Fast<u64, Cloid>, Seq<Cloid, u64>);
type Tracker = Seq<User, Track>;
struct Level<M>(
    Map<[u64; 2], u64>,
    VecDeque<[u64; 4]>,
    [Option<u64>; 3],
    [u64; 2],
    std::marker::PhantomData<M>,
);
type Half<M> = Map<u64, Level<M>>;
#[cfg(not(control))]
struct Share(User, u64);
#[cfg(control)]
struct Share(User, [u64; 2]);
struct Builder(User, u64, Vec<Share>);

enum Life {
    A,
    B,
    C,
    D,
    E,
}
enum Origin {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J(u64),
    K,
}
struct Relations(Vec<u64>, Option<u64>, Option<u64>);
struct Core(
    Option<u64>,
    u64,
    bool,
    Relations,
    Origin,
    Option<Cloid>,
    Option<Builder>,
    bool,
    u64,
);
struct Order(
    Option<u64>,
    Option<u64>,
    bool,
    u64,
    u64,
    u32,
    User,
    Option<Life>,
    Core,
    u64,
);
enum Slot<M> {
    Free(usize),
    Live(Order, std::marker::PhantomData<M>),
}
struct Slab<M>(Vec<Slot<M>>, u64, u64);
struct Outer<M>(
    [Half<M>; 2],
    Fast<u64, u64>,
    Tracker,
    Slab<M>,
    Rows<M>,
    Option<std::num::NonZeroU64>,
    u64,
);
#[inline(never)]
fn paths<M>() {
    black_box(drop_in_place::<Outer<M>> as *const ());
    black_box(drop_in_place::<Rows<M>> as *const ());
    black_box(drop_in_place::<Half<M>> as *const ());
    black_box(drop_in_place::<Fast<u64, u64>> as *const ());
    black_box(drop_in_place::<Tracker> as *const ());
    black_box(drop_in_place::<Slab<M>> as *const ());
}
struct First;
struct Second;
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
fn main() {
    #[cfg(not(second))]
    black_box(paths::<First> as fn());
    #[cfg(second)]
    black_box(paths::<Second> as fn());
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Slot<First>>() == 272);
    assert!(offset_of!(Order, 8.3.0) == 80);
    assert!(offset_of!(Order, 8.6) == 120);
    assert!(size_of::<Level<First>>() == 128);
    assert!(size_of::<Value<First>>() == 88);
    assert!(offset_of!(Outer<First>, 0) == 168);
    assert!(offset_of!(Outer<First>, 1) == 0);
    assert!(offset_of!(Outer<First>, 2) == 56);
    assert!(offset_of!(Outer<First>, 3) == 128);
    assert!(offset_of!(Outer<First>, 4) == 232);
};
