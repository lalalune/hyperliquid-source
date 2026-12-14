#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearhit round 6 (h): rsc4_nearev_db's context menu (fn pointers only) over BTreeMap<i64, (Result<VecDeque<(u64, [u64; 2])>, BTreeMap<u64, [u64; 2]>>, VecDeque<[u8; 32]>, Option<[u64; 5]>, [u64; 2])>, each inner map pinned by pin_b.
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet, VecDeque};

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
/// Keeps each map's (and set's) IntoIter::dying_next out of line: a second and third caller (next,
/// next_back) besides the map's own drop, as when #115 also iterates the map by value.
#[inline(never)]
pub fn pin_m<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
}
#[inline(never)]
pub fn pin_s<K: 'static>() {
    black_box(<btree_set::IntoIter<K> as Iterator>::next as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
    black_box(<btree_set::IntoIter<K> as DoubleEndedIterator>::next_back as fn(&mut btree_set::IntoIter<K>) -> Option<K>);
    black_box(core::ptr::drop_in_place::<btree_set::IntoIter<K>> as unsafe fn(*mut btree_set::IntoIter<K>));
}
#[inline(never)]
pub fn pin_a<K: 'static, V: 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn pin_b<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn pin_c<K: 'static, V: 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
}
#[inline(never)]
pub fn run_all(n: usize) -> usize {
    ctx_dm::<i64, (Result<VecDeque<(u64, ([u64; 2],))>, BTreeMap<u64, ([u64; 2],)>>, VecDeque<([u8; 32],)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ([u64; 2],)>();
    ctx_di::<i64, (Result<VecDeque<(u64, (([u64; 2],),))>, BTreeMap<u64, (([u64; 2],),)>>, VecDeque<(([u8; 32],),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (([u64; 2],),)>();
    ctx_cl::<i64, (Result<VecDeque<(u64, ((([u64; 2],),),))>, BTreeMap<u64, ((([u64; 2],),),)>>, VecDeque<((([u8; 32],),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((([u64; 2],),),)>();
    ctx_ins::<i64, (Result<VecDeque<(u64, (((([u64; 2],),),),))>, BTreeMap<u64, (((([u64; 2],),),),)>>, VecDeque<(((([u8; 32],),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((([u64; 2],),),),)>();
    ctx_ve::<i64, (Result<VecDeque<(u64, ((((([u64; 2],),),),),))>, BTreeMap<u64, ((((([u64; 2],),),),),)>>, VecDeque<((((([u8; 32],),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((([u64; 2],),),),),)>();
    ctx_en::<i64, (Result<VecDeque<(u64, (((((([u64; 2],),),),),),))>, BTreeMap<u64, (((((([u64; 2],),),),),),)>>, VecDeque<(((((([u8; 32],),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((([u64; 2],),),),),),)>();
    ctx_rm::<i64, (Result<VecDeque<(u64, ((((((([u64; 2],),),),),),),))>, BTreeMap<u64, ((((((([u64; 2],),),),),),),)>>, VecDeque<((((((([u8; 32],),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((([u64; 2],),),),),),),)>();
    ctx_oe::<i64, (Result<VecDeque<(u64, (((((((([u64; 2],),),),),),),),))>, BTreeMap<u64, (((((((([u64; 2],),),),),),),),)>>, VecDeque<(((((((([u8; 32],),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((([u64; 2],),),),),),),),)>();
    ctx_co::<i64, (Result<VecDeque<(u64, ((((((((([u64; 2],),),),),),),),),))>, BTreeMap<u64, ((((((((([u64; 2],),),),),),),),),)>>, VecDeque<((((((((([u8; 32],),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((((([u64; 2],),),),),),),),),)>();
    ctx_inx::<i64, (Result<VecDeque<(u64, (((((((((([u64; 2],),),),),),),),),),))>, BTreeMap<u64, (((((((((([u64; 2],),),),),),),),),),)>>, VecDeque<(((((((((([u8; 32],),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((((([u64; 2],),),),),),),),),),)>();
    ctx_it::<i64, (Result<VecDeque<(u64, ((((((((((([u64; 2],),),),),),),),),),),))>, BTreeMap<u64, ((((((((((([u64; 2],),),),),),),),),),),)>>, VecDeque<((((((((((([u8; 32],),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((((((([u64; 2],),),),),),),),),),),)>();
    ctx_pf::<i64, (Result<VecDeque<(u64, (((((((((((([u64; 2],),),),),),),),),),),),))>, BTreeMap<u64, (((((((((((([u64; 2],),),),),),),),),),),),)>>, VecDeque<(((((((((((([u8; 32],),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((((((([u64; 2],),),),),),),),),),),),)>();
    ctx_ap::<i64, (Result<VecDeque<(u64, ((((((((((((([u64; 2],),),),),),),),),),),),),))>, BTreeMap<u64, ((((((((((((([u64; 2],),),),),),),),),),),),),)>>, VecDeque<((((((((((((([u8; 32],),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((((((((([u64; 2],),),),),),),),),),),),),)>();
    ctx_so::<i64, (Result<VecDeque<(u64, (((((((((((((([u64; 2],),),),),),),),),),),),),),))>, BTreeMap<u64, (((((((((((((([u64; 2],),),),),),),),),),),),),),)>>, VecDeque<(((((((((((((([u8; 32],),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((((((((([u64; 2],),),),),),),),),),),),),),)>();
    ctx_ex::<i64, (Result<VecDeque<(u64, ((((((((((((((([u64; 2],),),),),),),),),),),),),),),))>, BTreeMap<u64, ((((((((((((((([u64; 2],),),),),),),),),),),),),),),)>>, VecDeque<((((((((((((((([u8; 32],),),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((((((((((([u64; 2],),),),),),),),),),),),),),),)>();
    ctx_dqi::<i64, (Result<VecDeque<(u64, (((((((((((((((([u64; 2],),),),),),),),),),),),),),),),))>, BTreeMap<u64, (((((((((((((((([u64; 2],),),),),),),),),),),),),),),),)>>, VecDeque<(((((((((((((((([u8; 32],),),),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((((((((((([u64; 2],),),),),),),),),),),),),),),),)>();
    ctx_dqc::<i64, (Result<VecDeque<(u64, ((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),))>, BTreeMap<u64, ((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),)>>, VecDeque<((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),)>();
    ctx_vc::<i64, (Result<VecDeque<(u64, (((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),))>, BTreeMap<u64, (((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),)>>, VecDeque<(((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),)>();
    ctx_dv::<i64, (Result<VecDeque<(u64, ((((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),),))>, BTreeMap<u64, ((((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),),)>>, VecDeque<((((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, ((((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),),)>();
    ctx_vcl::<i64, (Result<VecDeque<(u64, (((((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),),),))>, BTreeMap<u64, (((((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),),),)>>, VecDeque<(((((((((((((((((((([u8; 32],),),),),),),),),),),),),),),),),),),),)>, Option<[u64; 5]>, [u64; 2])>();
    pin_b::<u64, (((((((((((((((((((([u64; 2],),),),),),),),),),),),),),),),),),),),)>();
    n
}
