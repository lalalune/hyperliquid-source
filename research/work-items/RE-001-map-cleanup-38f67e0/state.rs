#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::BTreeMap as Tree, hint::black_box, ptr::drop_in_place};
type Seq<V> = indexmap::IndexMap<u64, V>;
type A = Map<[u8; 20], u16>;
type B = Map<u64, u64>;
type C = Map<[u32; 4], ()>;
type D = Map<u8, Tree<u64, [u32; 3]>>;
type E = Tree<u32, u32>;
#[repr(C)]
struct Pair(A, B, [u64; 11]);
type Extra = Option<Pair>;
#[repr(C)]
struct Owned(String, String, C, D, [u64; 8]);
enum State {
    Large(Box<Owned>, Seq<[u64; 3]>, Extra, Seq<[u64; 4]>),
    Small(B, C, [u64; 2], E),
}
#[inline(never)]
pub fn entry() {
    black_box(drop_in_place::<Name> as *const ());
    parent();
    black_box(IntoIter::<u8, Tree<u64, [u32; 3]>>::next as *const ());
    black_box(IntoIter::<u8, Tree<u64, [u32; 3]>>::next_back as *const ());
    black_box(drop_in_place::<Tree<u64, [u32; 3]>> as *const ());
    black_box(IntoIter::<u64, [u32; 3]>::next as *const ());
    black_box(IntoIter::<u64, [u32; 3]>::next_back as *const ());
    black_box(drop_in_place::<A> as *const ());
    use std::collections::btree_map::IntoIter;
    black_box(IntoIter::<[u8; 20], u16>::next as *const ());
    black_box(IntoIter::<u64, u64>::next as *const ());
    black_box(IntoIter::<u32, u32>::next as *const ());
    black_box(drop_in_place::<std::collections::VecDeque<(u8, Tree<u64, [u32; 3]>)>> as *const ());
    black_box(drop_in_place::<IntoIter<u8, Tree<u64, [u32; 3]>>> as *const ());
    black_box(drop_in_place::<State> as *const ());
    black_box(drop_in_place::<Extra> as *const ());
    black_box(drop_in_place::<B> as *const ());
    black_box(drop_in_place::<C> as *const ());
}
const _: () = {
    assert!(size_of::<State>() == 0x130);
    assert!(size_of::<Owned>() == 0xb0);
    assert!(size_of::<Extra>() == 0x98);
    assert!(std::mem::offset_of!(Owned, 2) == 0x30);
    assert!(std::mem::offset_of!(Owned, 3) == 0x50);
};
type Tier = (String, Map<u64, [u64; 4]>, u64);
type Daily = Map<u64, [u64; 2]>;
type User = [u8; 20];
struct Meta(Vec<(String, u64)>, Map<i32, Tier>, String, [u64; 2]);
struct Users(
    indexmap::IndexMap<User, ([u64; 11], Daily)>,
    Tree<User, ()>,
    B,
    indexmap::IndexMap<User, Seq<u64>>,
    Tree<User, ()>,
    u64,
);
#[repr(C)]
struct Oracle(
    Vec<[u64; 6]>,
    [Map<u64, [u64; 3]>; 4],
    [u64; 3],
    Map<u64, [u64; 3]>,
    [u64; 4],
    Map<u64, [u64; 3]>,
    B,
    B,
    B,
    Map<[u64; 2], [u64; 4]>,
    [u64; 4],
);
struct House(
    Meta,
    Users,
    Oracle,
    Daily,
    #[cfg(not(moved))] [u64; 4],
    E,
    C,
    C,
    C,
    State,
    #[cfg(moved)] [u64; 4],
    [u64; 6],
);
#[inline(never)]
pub fn parent() {
    use std::collections::{VecDeque, btree_map::IntoIter};
    black_box(IntoIter::<i32, Tier>::next_back as *const ());
    black_box(IntoIter::<u64, [u64; 4]>::next as *const ());
    black_box(IntoIter::<u64, [u64; 4]>::next_back as *const ());
    black_box(drop_in_place::<House> as *const ());
    black_box(drop_in_place::<Users> as *const ());
    black_box(drop_in_place::<Oracle> as *const ());
    black_box(drop_in_place::<Daily> as *const ());
    black_box(IntoIter::<u64, [u64; 2]>::next as *const ());
    black_box(IntoIter::<i32, Tier>::next as *const ());
    black_box(drop_in_place::<IntoIter<i32, Tier>> as *const ());
    black_box(drop_in_place::<VecDeque<(i32, Tier)>> as *const ());
    black_box(drop_in_place::<Map<u64, [u64; 4]>> as *const ());
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<House>() == 0x510);
    assert!(offset_of!(House, 1) == 0x60);
    assert!(offset_of!(House, 2) == 0x148);
    assert!(offset_of!(House, 3) == 0x2f8);
    assert!(offset_of!(Meta, 1) == 0x30);
    assert!(offset_of!(Meta, 2) == 0x18);
    #[cfg(not(moved))]
    assert!(offset_of!(House, 5) == 0x4c8 && offset_of!(House, 9) == 0x378);
    #[cfg(moved)]
    assert!(offset_of!(House, 4) == 0x4a8 && offset_of!(House, 8) == 0x378);
};

// Separate 80-byte row using the same nested map as Owned.
#[repr(C)]
struct Name(String, #[cfg(moved)] u64, D, [u64; 3]);
#[cfg(not(moved))]
const _: () = assert!(size_of::<Name>() == 80 && std::mem::offset_of!(Name, 1) == 24);
