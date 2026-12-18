#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
type User = [u8; 20];
type Id = [u8; 32];
struct Validator(Map<User, u64>, User, User);
struct Epoch(
    Map<Id, Validator>,
    #[cfg(not(control))] [u32; 3],
    #[cfg(control)] [u32; 2],
);
type Iter = IntoIter<u64, Epoch>;
#[inline(never)]
pub fn entry() {
    black_box(drop_in_place::<Iter> as *const ());
    black_box(drop_in_place::<Epoch> as *const ());
    black_box(drop_in_place::<[(Id, Validator)]> as *const ());
    black_box(Iter::next as *const ());
    black_box(IntoIter::<Id, Validator>::next as *const ());
}
#[cfg(not(control))]
const _: () = assert!(size_of::<Epoch>() == 48 && size_of::<(Id, Validator)>() == 104);
#[cfg(control)]
const _: () = assert!(size_of::<Epoch>() == 40);
