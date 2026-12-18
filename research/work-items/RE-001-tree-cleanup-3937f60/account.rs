//! Only destruction is modeled. Other scalar contents are unspecified.
#![allow(dead_code)]
use std::{
    collections::{BTreeMap as Tree, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};
type Address = [u8; 20];
type Word = [u64; 4];
type Slots = Tree<Word, Word>;
#[repr(C)]
struct Info(
    #[cfg(not(control))] [u64; 4],
    #[cfg(control)] [u64; 5],
    Option<bytes::Bytes>,
    #[cfg(not(control))] [u64; 5],
    #[cfg(control)] [u64; 4],
);
#[repr(C)]
struct Storage([u64; 2], Option<Slots>);
struct Account(Info, Storage);
type State = Tree<Address, Account>;
#[inline(never)]
pub fn entry() {
    black_box(drop_in_place::<State> as *const ());
    black_box(drop_in_place::<Option<Slots>> as *const ());
    black_box(IntoIter::<Address, Account>::next as *const ());
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Account>() == 152 && offset_of!(Account, 1) == 0);
    assert!(offset_of!(Storage, 1) == 16 && offset_of!(Account, 0) == 48);
    #[cfg(not(control))]
    assert!(offset_of!(Info, 1) == 32);
    #[cfg(control)]
    assert!(offset_of!(Info, 1) == 40);
};
