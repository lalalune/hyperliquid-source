include!("jem.rs");
use std::collections::BTreeSet;
use std::hint::black_box;

type Key = [u8; 32];

#[cfg(tree_first)]
pub enum State {
    Tree(BTreeSet<Key>),
    List(Vec<Key>, u64),
}

#[cfg(list_first)]
pub enum State {
    List(Vec<Key>, u64),
    Tree(BTreeSet<Key>),
}

#[repr(C)]
pub struct Head(Vec<Key>, u64, State);

const _: () = {
    assert!(std::mem::offset_of!(Head, 2) == 32);
    assert!(std::mem::size_of::<State>() == 32);
};

#[inline(never)]
pub fn drain(set: BTreeSet<Key>) -> usize {
    set.into_iter().map(|row| row[0] as usize).sum()
}

fn main() {
    black_box(drain as fn(_) -> _);
    black_box(std::ptr::drop_in_place::<Head> as unsafe fn(*mut _));
}
