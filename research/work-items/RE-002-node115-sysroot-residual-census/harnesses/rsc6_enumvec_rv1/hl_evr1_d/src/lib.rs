#![forbid(unsafe_code)]
#![allow(dead_code)]
//! enumvec reviewer probe rv1 (codegen-units 10): rsc6_nearhit_rv1's per-value context (BTreeMap<[u8; 20], V>
//! from_iter, inner map drop, inner IntoIter next and drop, value drop, remove) over the three nearhit_rv1 value types plus A = 20-byte key, B = u64. Fn pointers only.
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
pub fn run_all(n: usize) -> usize {
    g::<((((u64,),),),), u64>();
    g::<((((u64,),),),), [u64; 13]>();
    g::<(((((K20,),),),),), [u64; 9]>();
    g::<((((K20,),),),), u64>();
    black_box(n)
}
