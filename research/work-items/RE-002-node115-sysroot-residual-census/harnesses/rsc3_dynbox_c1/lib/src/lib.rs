#![forbid(unsafe_code)]
#![allow(dead_code)]
//! std-only BTreeMap/VecDeque instantiations over key/value tuples whose layouts and drop orders are solved
//! from node #115 drop glue (package dynbox). Every context function gets its key nested in a distinct number of 1-tuples; value types (and their
//! inner maps) are shared across contexts, so inner BTreeMap/VecDeque helpers such as IntoIter::dying_next
//! keep many callers and stay out of line, as in node #115.
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap, BTreeSet, VecDeque};

#[inline(never)]
pub fn ctx_dm<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}
#[inline(never)]
pub fn ctx_di<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
}
#[inline(never)]
pub fn ctx_cl<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn ctx_ins<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
}
#[inline(never)]
pub fn ctx_ve<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(btree_map::VacantEntry<'static, K, V>, V) -> &'static mut V);
}
#[inline(never)]
pub fn ctx_en<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::entry as fn(&'static mut BTreeMap<K, V>, K) -> btree_map::Entry<'static, K, V>);
}
#[inline(never)]
pub fn ctx_rm<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
}
#[inline(never)]
pub fn ctx_oe<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(btree_map::OccupiedEntry::<'static, K, V>::remove_entry as fn(btree_map::OccupiedEntry<'static, K, V>) -> (K, V));
}
#[inline(never)]
pub fn ctx_co<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<Vec<(K, V)>> as fn(Vec<(K, V)>) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn ctx_inx<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn ctx_it<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<btree_map::Iter<'static, K, V> as Iterator>::next as fn(&mut btree_map::Iter<'static, K, V>) -> Option<(&'static K, &'static V)>);
}
#[inline(never)]
pub fn ctx_pf<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn ctx_ap<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::append as fn(&mut BTreeMap<K, V>, &mut BTreeMap<K, V>));
}
#[inline(never)]
pub fn ctx_so<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(BTreeMap::<K, V>::split_off::<K> as fn(&mut BTreeMap<K, V>, &K) -> BTreeMap<K, V>);
}
#[inline(never)]
pub fn ctx_ex<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<BTreeMap<K, V> as Extend<(K, V)>>::extend::<Vec<(K, V)>> as fn(&mut BTreeMap<K, V>, Vec<(K, V)>));
}
#[inline(never)]
pub fn ctx_dqi<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(VecDeque::<(K, V)>::insert as fn(&mut VecDeque<(K, V)>, usize, (K, V)));
}
#[inline(never)]
pub fn ctx_dqc<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<VecDeque<(K, V)> as Clone>::clone as fn(&VecDeque<(K, V)>) -> VecDeque<(K, V)>);
}
#[inline(never)]
pub fn ctx_vc<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<Vec<(K, V)> as Clone>::clone as fn(&Vec<(K, V)>) -> Vec<(K, V)>);
}
#[inline(never)]
pub fn ctx_dv<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(core::ptr::drop_in_place::<V> as unsafe fn(*mut V));
}
#[inline(never)]
pub fn ctx_vcl<K: Ord + Clone + 'static, V: Clone + 'static>() {
    black_box(<V as Clone>::clone as fn(&V) -> V);
}
#[inline(never)]
pub fn run_all(_n: usize) {
    ctx_dm::<u8, BTreeSet<[u8; 20]>>();
    ctx_di::<(u8,), BTreeSet<[u8; 20]>>();
    ctx_cl::<((u8,),), BTreeSet<[u8; 20]>>();
    ctx_ins::<(((u8,),),), BTreeSet<[u8; 20]>>();
    ctx_ve::<((((u8,),),),), BTreeSet<[u8; 20]>>();
    ctx_en::<(((((u8,),),),),), BTreeSet<[u8; 20]>>();
    ctx_rm::<((((((u8,),),),),),), BTreeSet<[u8; 20]>>();
    ctx_oe::<(((((((u8,),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_co::<((((((((u8,),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_inx::<(((((((((u8,),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_it::<((((((((((u8,),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_pf::<(((((((((((u8,),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_ap::<((((((((((((u8,),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_so::<(((((((((((((u8,),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_ex::<((((((((((((((u8,),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dqi::<(((((((((((((((u8,),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dqc::<((((((((((((((((u8,),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_vc::<(((((((((((((((((u8,),),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dv::<((((((((((((((((((u8,),),),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_vcl::<(((((((((((((((((((u8,),),),),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dm::<u64, BTreeSet<[u8; 20]>>();
    ctx_di::<(u64,), BTreeSet<[u8; 20]>>();
    ctx_cl::<((u64,),), BTreeSet<[u8; 20]>>();
    ctx_ins::<(((u64,),),), BTreeSet<[u8; 20]>>();
    ctx_ve::<((((u64,),),),), BTreeSet<[u8; 20]>>();
    ctx_en::<(((((u64,),),),),), BTreeSet<[u8; 20]>>();
    ctx_rm::<((((((u64,),),),),),), BTreeSet<[u8; 20]>>();
    ctx_oe::<(((((((u64,),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_co::<((((((((u64,),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_inx::<(((((((((u64,),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_it::<((((((((((u64,),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_pf::<(((((((((((u64,),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_ap::<((((((((((((u64,),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_so::<(((((((((((((u64,),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_ex::<((((((((((((((u64,),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dqi::<(((((((((((((((u64,),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dqc::<((((((((((((((((u64,),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_vc::<(((((((((((((((((u64,),),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dv::<((((((((((((((((((u64,),),),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_vcl::<(((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),), BTreeSet<[u8; 20]>>();
    ctx_dm::<[u8; 20], (BTreeSet<[u8; 20]>, u64)>();
    ctx_di::<([u8; 20],), (BTreeSet<[u8; 20]>, u64)>();
    ctx_cl::<(([u8; 20],),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_ins::<((([u8; 20],),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_ve::<(((([u8; 20],),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_en::<((((([u8; 20],),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_rm::<(((((([u8; 20],),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_oe::<((((((([u8; 20],),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_co::<(((((((([u8; 20],),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_inx::<((((((((([u8; 20],),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_it::<(((((((((([u8; 20],),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_pf::<((((((((((([u8; 20],),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_ap::<(((((((((((([u8; 20],),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_so::<((((((((((((([u8; 20],),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_ex::<(((((((((((((([u8; 20],),),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_dqi::<((((((((((((((([u8; 20],),),),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_dqc::<(((((((((((((((([u8; 20],),),),),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_vc::<((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_dv::<(((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_vcl::<((((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),),), (BTreeSet<[u8; 20]>, u64)>();
    ctx_dm::<[u8; 20], (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_di::<([u8; 20],), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_cl::<(([u8; 20],),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_ins::<((([u8; 20],),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_ve::<(((([u8; 20],),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_en::<((((([u8; 20],),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_rm::<(((((([u8; 20],),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_oe::<((((((([u8; 20],),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_co::<(((((((([u8; 20],),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_inx::<((((((((([u8; 20],),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_it::<(((((((((([u8; 20],),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_pf::<((((((((((([u8; 20],),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_ap::<(((((((((((([u8; 20],),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_so::<((((((((((((([u8; 20],),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_ex::<(((((((((((((([u8; 20],),),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_dqi::<((((((((((((((([u8; 20],),),),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_dqc::<(((((((((((((((([u8; 20],),),),),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_vc::<((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_dv::<(((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_vcl::<((((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),),), (BTreeMap<[u64; 4], [u64; 10]>, u64)>();
    ctx_dm::<[u8; 20], (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_di::<([u8; 20],), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_cl::<(([u8; 20],),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_ins::<((([u8; 20],),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_ve::<(((([u8; 20],),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_en::<((((([u8; 20],),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_rm::<(((((([u8; 20],),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_oe::<((((((([u8; 20],),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_co::<(((((((([u8; 20],),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_inx::<((((((((([u8; 20],),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_it::<(((((((((([u8; 20],),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_pf::<((((((((((([u8; 20],),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_ap::<(((((((((((([u8; 20],),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_so::<((((((((((((([u8; 20],),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_ex::<(((((((((((((([u8; 20],),),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_dqi::<((((((((((((((([u8; 20],),),),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_dqc::<(((((((((((((((([u8; 20],),),),),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_vc::<((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_dv::<(((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_vcl::<((((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),),), (BTreeMap<[u32; 3], [u64; 4]>, u64)>();
    ctx_dm::<u64, (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_di::<(u64,), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_cl::<((u64,),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_ins::<(((u64,),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_ve::<((((u64,),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_en::<(((((u64,),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_rm::<((((((u64,),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_oe::<(((((((u64,),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_co::<((((((((u64,),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_inx::<(((((((((u64,),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_it::<((((((((((u64,),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_pf::<(((((((((((u64,),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_ap::<((((((((((((u64,),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_so::<(((((((((((((u64,),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_ex::<((((((((((((((u64,),),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_dqi::<(((((((((((((((u64,),),),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_dqc::<((((((((((((((((u64,),),),),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_vc::<(((((((((((((((((u64,),),),),),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_dv::<((((((((((((((((((u64,),),),),),),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_vcl::<(((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),), (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>();
    ctx_dm::<u64, (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_di::<(u64,), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_cl::<((u64,),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_ins::<(((u64,),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_ve::<((((u64,),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_en::<(((((u64,),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_rm::<((((((u64,),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_oe::<(((((((u64,),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_co::<((((((((u64,),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_inx::<(((((((((u64,),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_it::<((((((((((u64,),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_pf::<(((((((((((u64,),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_ap::<((((((((((((u64,),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_so::<(((((((((((((u64,),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_ex::<((((((((((((((u64,),),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_dqi::<(((((((((((((((u64,),),),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_dqc::<((((((((((((((((u64,),),),),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_vc::<(((((((((((((((((u64,),),),),),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_dv::<((((((((((((((((((u64,),),),),),),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_vcl::<(((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),), (String, String, Option<String>, Vec<String>, u64, u64)>();
    ctx_dm::<[u8; 20], Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_di::<([u8; 20],), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_cl::<(([u8; 20],),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ins::<((([u8; 20],),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ve::<(((([u8; 20],),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_en::<((((([u8; 20],),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_rm::<(((((([u8; 20],),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_oe::<((((((([u8; 20],),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_co::<(((((((([u8; 20],),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_inx::<((((((((([u8; 20],),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_it::<(((((((((([u8; 20],),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_pf::<((((((((((([u8; 20],),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ap::<(((((((((((([u8; 20],),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_so::<((((((((((((([u8; 20],),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ex::<(((((((((((((([u8; 20],),),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dqi::<((((((((((((((([u8; 20],),),),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dqc::<(((((((((((((((([u8; 20],),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_vc::<((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dv::<(((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_vcl::<((((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dm::<[u8; 20], Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_di::<([u8; 20],), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_cl::<(([u8; 20],),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ins::<((([u8; 20],),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ve::<(((([u8; 20],),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_en::<((((([u8; 20],),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_rm::<(((((([u8; 20],),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_oe::<((((((([u8; 20],),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_co::<(((((((([u8; 20],),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_inx::<((((((((([u8; 20],),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_it::<(((((((((([u8; 20],),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_pf::<((((((((((([u8; 20],),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ap::<(((((((((((([u8; 20],),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_so::<((((((((((((([u8; 20],),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_ex::<(((((((((((((([u8; 20],),),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dqi::<((((((((((((((([u8; 20],),),),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dqc::<(((((((((((((((([u8; 20],),),),),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_vc::<((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dv::<(((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_vcl::<((((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),),), Result<Vec<([u8; 32], [u64; 10])>, BTreeMap<[u8; 32], [u64; 10]>>>();
    ctx_dm::<u64, Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_di::<(u64,), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_cl::<((u64,),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_ins::<(((u64,),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_ve::<((((u64,),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_en::<(((((u64,),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_rm::<((((((u64,),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_oe::<(((((((u64,),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_co::<((((((((u64,),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_inx::<(((((((((u64,),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_it::<((((((((((u64,),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_pf::<(((((((((((u64,),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_ap::<((((((((((((u64,),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_so::<(((((((((((((u64,),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_ex::<((((((((((((((u64,),),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_dqi::<(((((((((((((((u64,),),),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_dqc::<((((((((((((((((u64,),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_vc::<(((((((((((((((((u64,),),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_dv::<((((((((((((((((((u64,),),),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_vcl::<(((((((((((((((((((u64,),),),),),),),),),),),),),),),),),),), Result<VecDeque<([u8; 20], u64)>, BTreeMap<[u8; 20], u64>>>();
    ctx_dm::<String, (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_di::<(String,), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_cl::<((String,),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_ins::<(((String,),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_ve::<((((String,),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_en::<(((((String,),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_rm::<((((((String,),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_oe::<(((((((String,),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_co::<((((((((String,),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_inx::<(((((((((String,),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_it::<((((((((((String,),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_pf::<(((((((((((String,),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_ap::<((((((((((((String,),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_so::<(((((((((((((String,),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_ex::<((((((((((((((String,),),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_dqi::<(((((((((((((((String,),),),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_dqc::<((((((((((((((((String,),),),),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_vc::<(((((((((((((((((String,),),),),),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_dv::<((((((((((((((((((String,),),),),),),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_vcl::<(((((((((((((((((((String,),),),),),),),),),),),),),),),),),),), (Vec<([u8; 32], (String, [u64; 11]))>, [u64; 11])>();
    ctx_dm::<[u8; 20], (String, String, [u64; 5])>();
    ctx_di::<([u8; 20],), (String, String, [u64; 5])>();
    ctx_cl::<(([u8; 20],),), (String, String, [u64; 5])>();
    ctx_ins::<((([u8; 20],),),), (String, String, [u64; 5])>();
    ctx_ve::<(((([u8; 20],),),),), (String, String, [u64; 5])>();
    ctx_en::<((((([u8; 20],),),),),), (String, String, [u64; 5])>();
    ctx_rm::<(((((([u8; 20],),),),),),), (String, String, [u64; 5])>();
    ctx_oe::<((((((([u8; 20],),),),),),),), (String, String, [u64; 5])>();
    ctx_co::<(((((((([u8; 20],),),),),),),),), (String, String, [u64; 5])>();
    ctx_inx::<((((((((([u8; 20],),),),),),),),),), (String, String, [u64; 5])>();
    ctx_it::<(((((((((([u8; 20],),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_pf::<((((((((((([u8; 20],),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_ap::<(((((((((((([u8; 20],),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_so::<((((((((((((([u8; 20],),),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_ex::<(((((((((((((([u8; 20],),),),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_dqi::<((((((((((((((([u8; 20],),),),),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_dqc::<(((((((((((((((([u8; 20],),),),),),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_vc::<((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_dv::<(((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),), (String, String, [u64; 5])>();
    ctx_vcl::<((((((((((((((((((([u8; 20],),),),),),),),),),),),),),),),),),),), (String, String, [u64; 5])>();
}
