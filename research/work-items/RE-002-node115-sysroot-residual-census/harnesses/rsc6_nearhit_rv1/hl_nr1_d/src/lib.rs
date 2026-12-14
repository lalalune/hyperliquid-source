#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearhit reviewer probe rv1 (codegen-units 8): rsc6_enumvec_k's ke3 context (from_iter, inner map drop, inner
//! IntoIter next and drop, value drop, remove; one #[inline(never)] fn per value type) over BTreeMap<[u8; 20], V>
//! with V = Result<VecDeque<(A, B)>, BTreeMap<A, B>> for the three value drop glues #115's landing pads call
//! (16-, 112- and 96-byte elements), plus OccupiedEntry remove_entry/remove for the 96-byte one. Fn pointers only.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
pub type R<A, B> = Result<VecDeque<(A, B)>, BTreeMap<A, B>>;
pub type K20 = [u8; 20];

#[inline(never)]
pub fn g<A: Ord + 'static, B: 'static>() {
    black_box(<BTreeMap<K20, R<A, B>> as FromIterator<(K20, R<A, B>)>>::from_iter::<Vec<(K20, R<A, B>)>> as fn(Vec<(K20, R<A, B>)>) -> BTreeMap<K20, R<A, B>>);
    black_box(core::ptr::drop_in_place::<BTreeMap<A, B>> as unsafe fn(*mut BTreeMap<A, B>));
    black_box(<btree_map::IntoIter<A, B> as Iterator>::next as fn(&mut btree_map::IntoIter<A, B>) -> Option<(A, B)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<A, B>> as unsafe fn(*mut btree_map::IntoIter<A, B>));
    black_box(core::ptr::drop_in_place::<R<A, B>> as unsafe fn(*mut R<A, B>));
    black_box(BTreeMap::<K20, R<A, B>>::remove::<K20> as fn(&mut BTreeMap<K20, R<A, B>>, &K20) -> Option<R<A, B>>);
}
#[inline(never)]
pub fn ge<A: Ord + 'static, B: 'static>() {
    g::<A, B>();
    black_box(btree_map::OccupiedEntry::<'static, K20, R<A, B>>::remove_entry as fn(btree_map::OccupiedEntry<'static, K20, R<A, B>>) -> (K20, R<A, B>));
    black_box(btree_map::OccupiedEntry::<'static, K20, R<A, B>>::remove as fn(btree_map::OccupiedEntry<'static, K20, R<A, B>>) -> R<A, B>);
}
pub fn run_all(n: usize) -> usize {
    g::<(((u64,),),), u64>();
    g::<(((u64,),),), [u64; 13]>();
    g::<((((K20,),),),), [u64; 9]>();
    ge::<(((((K20,),),),),), [u64; 9]>();
    black_box(n)
}
