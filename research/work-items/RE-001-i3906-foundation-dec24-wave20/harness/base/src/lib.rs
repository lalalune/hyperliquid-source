//! Drop of a list of groups of rows. A row holds two equal halves with optional lists of 32-byte items.
use std::hint::black_box;
pub type Items = Option<Vec<[u64; 4]>>;
/// Optional part of a half: the first word distinguishes three cases, the list is at +0x28.
#[repr(C)]
pub struct Part { pub first: Option<u64>, pub words: [u64; 3], pub items: Items, pub more: [u64; 9] }
/// 0x120 bytes; the list of the half is declared, and so dropped, before the optional part.
pub struct Half { pub items: Items, pub part: Option<Part>, pub words: [u64; 16] }
#[repr(C)]
pub struct Row<const N: usize> { pub head: [u64; 6], pub a: Half, pub b: Half, pub tail: [u64; N] }
#[repr(C)]
pub struct Group<K, const N: usize> { pub key: K, pub rows: Vec<Row<N>> }
const _: () = {
    assert!(size_of::<Part>() == 0x88 && std::mem::offset_of!(Part, items) == 0x28);
    assert!(size_of::<Half>() == 0x120 && std::mem::offset_of!(Half, part) == 0 && std::mem::offset_of!(Half, items) == 0x88);
    assert!(size_of::<Row<3>>() == 648 && size_of::<Row<1>>() == 632);
};
#[inline(never)]
pub fn wide(v: Vec<Group<[u64; 2], 3>>) { drop(black_box(v)); }
#[inline(never)]
pub fn narrow(v: Vec<Group<u64, 1>>) { drop(black_box(v)); }
