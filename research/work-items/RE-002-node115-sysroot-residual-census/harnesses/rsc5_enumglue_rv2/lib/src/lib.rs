#![forbid(unsafe_code)]
#![allow(dead_code, clippy::type_complexity)]
//! rsc5 enumglue reviewer probe 2: VecDeque<T>::insert/insert_mut and the drop glue of T, [T] and VecDeque<T>
//! for 72-byte std tuples T that hold Result<VecDeque<(K20, [u64; 3])>, BTreeMap<K20, [u64; 3]>> at +0x10
//! between Copy arrays (the layout #115 glue 0x4531d90 drops). Taken through fn pointers only, so no harness
//! closure or comparator enters a std generic argument. K20 is [u32; 5] in nested 1-tuples (layout-identical)
//! so each context owns its inner map. Library built with codegen-units 2.
use core::hint::black_box;
use core::ptr::drop_in_place;
use std::collections::{btree_map, BTreeMap, VecDeque};
pub type R<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;

/// T = [u64;2] / (R, [u64;3]), R = Result<VecDeque<(K20, [u64; 3])>, BTreeMap<K20, [u64; 3]>> (72 B, R at +0x10)
#[inline(never)]
pub fn c0() {
    black_box(VecDeque::<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))>::insert as fn(&mut VecDeque<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))>, usize, ([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))));
    black_box(VecDeque::<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))>::insert_mut as for<'a> fn(&'a mut VecDeque<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))>, usize, ([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))) -> &'a mut ([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3])));
    black_box(drop_in_place::<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))> as unsafe fn(*mut ([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))));
    black_box(drop_in_place::<[([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))]> as unsafe fn(*mut [([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))]));
    black_box(drop_in_place::<VecDeque<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))>> as unsafe fn(*mut VecDeque<([u64; 2], (R<([u32; 5],), [u64; 3]>, [u64; 3]))>));
    black_box(<btree_map::IntoIter<([u32; 5],), [u64; 3]> as Iterator>::next as fn(&mut btree_map::IntoIter<([u32; 5],), [u64; 3]>) -> Option<(([u32; 5],), [u64; 3])>);
}

/// T = ([u64;2], R) / [u64;3], R = Result<VecDeque<(K20, [u64; 3])>, BTreeMap<K20, [u64; 3]>> (72 B, R at +0x10)
#[inline(never)]
pub fn c1() {
    black_box(VecDeque::<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])>::insert as fn(&mut VecDeque<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])>, usize, (([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])));
    black_box(VecDeque::<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])>::insert_mut as for<'a> fn(&'a mut VecDeque<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])>, usize, (([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])) -> &'a mut (([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3]));
    black_box(drop_in_place::<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])> as unsafe fn(*mut (([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])));
    black_box(drop_in_place::<[(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])]> as unsafe fn(*mut [(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])]));
    black_box(drop_in_place::<VecDeque<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])>> as unsafe fn(*mut VecDeque<(([u64; 2], R<(([u32; 5],),), [u64; 3]>), [u64; 3])>));
    black_box(<btree_map::IntoIter<(([u32; 5],),), [u64; 3]> as Iterator>::next as fn(&mut btree_map::IntoIter<(([u32; 5],),), [u64; 3]>) -> Option<((([u32; 5],),), [u64; 3])>);
}

/// T = [u8;16] / (R, [u8;24]), R = Result<VecDeque<(K20, [u64; 3])>, BTreeMap<K20, [u64; 3]>> (72 B, R at +0x10)
#[inline(never)]
pub fn c2() {
    black_box(VecDeque::<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))>::insert as fn(&mut VecDeque<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))>, usize, ([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))));
    black_box(VecDeque::<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))>::insert_mut as for<'a> fn(&'a mut VecDeque<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))>, usize, ([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))) -> &'a mut ([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24])));
    black_box(drop_in_place::<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))> as unsafe fn(*mut ([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))));
    black_box(drop_in_place::<[([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))]> as unsafe fn(*mut [([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))]));
    black_box(drop_in_place::<VecDeque<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))>> as unsafe fn(*mut VecDeque<([u8; 16], (R<((([u32; 5],),),), [u64; 3]>, [u8; 24]))>));
    black_box(<btree_map::IntoIter<((([u32; 5],),),), [u64; 3]> as Iterator>::next as fn(&mut btree_map::IntoIter<((([u32; 5],),),), [u64; 3]>) -> Option<(((([u32; 5],),),), [u64; 3])>);
}

/// T = ([u8;16], R) / [u64;3], R = Result<VecDeque<(K20, [u64; 3])>, BTreeMap<K20, [u64; 3]>> (72 B, R at +0x10)
#[inline(never)]
pub fn c3() {
    black_box(VecDeque::<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])>::insert as fn(&mut VecDeque<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])>, usize, (([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])));
    black_box(VecDeque::<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])>::insert_mut as for<'a> fn(&'a mut VecDeque<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])>, usize, (([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])) -> &'a mut (([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3]));
    black_box(drop_in_place::<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])> as unsafe fn(*mut (([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])));
    black_box(drop_in_place::<[(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])]> as unsafe fn(*mut [(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])]));
    black_box(drop_in_place::<VecDeque<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])>> as unsafe fn(*mut VecDeque<(([u8; 16], R<(((([u32; 5],),),),), [u64; 3]>), [u64; 3])>));
    black_box(<btree_map::IntoIter<(((([u32; 5],),),),), [u64; 3]> as Iterator>::next as fn(&mut btree_map::IntoIter<(((([u32; 5],),),),), [u64; 3]>) -> Option<((((([u32; 5],),),),), [u64; 3])>);
}

#[inline(never)]
pub fn run_all(_n: usize) {
    c0();
    c1();
    c2();
    c3();
}
