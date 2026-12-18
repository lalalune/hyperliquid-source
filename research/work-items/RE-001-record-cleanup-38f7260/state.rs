//! Rust layout probes for the two drop paths only. Scalar fields represent storage.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{
    collections::{BTreeMap as Tree, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};
type User = [u8; 20];
// Set operations are outside this comparison.
type Set = Tree<User, ()>;
#[cfg(not(control))]
type Time = [u32; 3];
#[cfg(control)]
type Time = u64;
#[cfg(not(control))]
type Member = [u64; 6];
#[cfg(control)]
type Member = [u64; 5];
struct Annotation(
    #[cfg(not(control))] Time,
    #[cfg(control)] [u64; 2],
    String,
    String,
    Option<String>,
    Vec<String>,
);
struct Spec(String, u8, u8);
struct Token(
    Option<User>,
    Spec,
    Vec<u64>,
    Time,
    u64,
    u64,
    Option<[u8; 21]>,
    Option<String>,
    Option<u64>,
    Set,
    u64,
    Option<Set>,
    Option<Annotation>,
);
enum Relation {
    Normal,
    Child,
    Parent(Set),
}
struct Vault(
    String,
    String,
    Time,
    User,
    User,
    Map<User, Member>,
    u64,
    bool,
    u64,
    bool,
    Relation,
    bool,
    bool,
);
#[inline(never)]
pub fn entry() {
    black_box(drop_in_place::<Token> as *const ());
    black_box(drop_in_place::<Vault> as *const ());
    black_box(IntoIter::<User, ()>::next as *const ());
    black_box(IntoIter::<User, Member>::next as *const ());
    black_box(drop_in_place::<Annotation> as *const ());
    black_box(drop_in_place::<Relation> as *const ());
    black_box(drop_in_place::<Option<Set>> as *const ());
}
const _: () = assert!(size_of::<Token>() == 0x158);
#[cfg(not(control))]
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Vault>() == 0xb8);
    assert!(offset_of!(Token, 1) == 0x30 && offset_of!(Token, 2) == 0x50);
    assert!(offset_of!(Token, 7) == 0x68 && offset_of!(Token, 9) == 0x100);
    assert!(offset_of!(Token, 11) == 0x10 && offset_of!(Token, 12) == 0x80);
    assert!(offset_of!(Vault, 0) == 0x20 && offset_of!(Vault, 1) == 0x38);
    assert!(offset_of!(Vault, 5) == 0x50 && offset_of!(Vault, 10) == 0);
    assert!(size_of::<(User, Member)>() == 72);
};
