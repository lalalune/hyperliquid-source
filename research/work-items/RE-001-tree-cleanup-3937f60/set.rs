#![allow(dead_code)]
use std::{
    collections::{BTreeMap as Tree, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};
type User = [u8; 20];
type Tail = Tree<u32, ()>;
#[repr(C)]
struct Pair(Tree<User, ()>, #[cfg(control)] u64, Tail);
#[inline(never)]
pub fn entry() {
    black_box(drop_in_place::<Pair> as *const ());
    black_box(drop_in_place::<Tail> as *const ());
    black_box(IntoIter::<User, ()>::next as *const ());
}
