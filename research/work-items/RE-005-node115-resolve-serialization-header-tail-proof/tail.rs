// Ownership projection of the signed row, informed by RE-008 consensus-writer-depth.
#![allow(dead_code)]
include!("alloc.rs");
use std::collections::{BTreeMap, VecDeque};
type Key = [u8; 20];
#[repr(C)]
pub struct Sig([u64; 8], u8);
pub enum Votes<T> {
    Ring(VecDeque<(Key, T)>),
    Tree(BTreeMap<Key, T>),
}
#[repr(C)]
pub struct Certificate(Votes<Sig>, [u64; 9]);
#[repr(C)]
pub struct Timed(Certificate, Votes<(u64, Sig)>, u64, Option<Certificate>);
pub enum Parent {
    Single(Certificate),
    Extended(Timed),
}
#[repr(C)]
pub struct Signed(Vec<[u8; 32]>, Parent, [u64; 13]);

#[no_mangle]
pub fn retain() {
    use std::ptr::drop_in_place;
    std::hint::black_box((
        drop_in_place::<Signed> as *const (),
        drop_in_place::<Parent> as *const (),
        drop_in_place::<BTreeMap<Key, (u64, Sig)>> as *const (),
    ));
}
#[no_mangle]
pub fn drain(it: &mut std::collections::btree_map::IntoIter<Key, Sig>) -> Option<(Key, Sig)> {
    it.next()
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Signed>() == 376);
    assert!(offset_of!(Signed, 1) == 24);
    assert!(offset_of!(Timed, 3) == 144);
    assert!(offset_of!(Timed, 1) == 104);
    assert!(size_of::<(Key, Sig)>() == 96);
    assert!(size_of::<(Key, (u64, Sig))>() == 104);
};
