#![allow(dead_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Words<const N: usize>([u64; N]);
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair<A, B>(A, B);
pub type M = BTreeMap<u64, u64>;
pub type L = L1Map<u64, u64>;
pub type LL = L1Map<u64, L1Map<u64, u64>>;
pub type S = String;
const fn small_limit<K, V>() -> usize { if size_of::<(K, V)>() >= 272 { 0 } else { SMALL_CAPACITY_THRESHOLD } }
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) { return None; }
    Some(from_sorted_rows(rows))
}
#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}
#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > small_limit::<K, V>() { L1Map::Large(rows.into_iter().collect()) }
    else { let mut ring: VecDeque<_> = rows.into(); ring.shrink_to_fit(); L1Map::Small(ring) }
}
mod call {
    use super::*;
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> { map.insert(key, value) }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
    pub fn tree_remove<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> { tree.remove(key) }
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }
}

#[repr(C)] #[derive(Clone)] pub struct C2<A, B>(pub A, pub B);
#[repr(C)] #[derive(Clone)] pub struct C3<A, B, C>(pub A, pub B, pub C);
#[repr(C)] #[derive(Clone)] pub struct C4<A, B, C, D>(pub A, pub B, pub C, pub D);
#[repr(C)] #[derive(Clone)] pub struct C5<A, B, C, D, E>(pub A, pub B, pub C, pub D, pub E);
#[repr(C)] #[derive(Clone)] pub struct C6<A, B, C, D, E, F>(pub A, pub B, pub C, pub D, pub E, pub F);
#[repr(C)] #[derive(Clone)] pub struct C7<A, B, C, D, E, F, G>(pub A, pub B, pub C, pub D, pub E, pub F, pub G);
#[repr(C)] #[derive(Clone)] pub struct C8<A, B, C, D, E, F, G, H>(pub A, pub B, pub C, pub D, pub E, pub F, pub G, pub H);
#[repr(C)] #[derive(Clone)] pub struct C9<A, B, C, D, E, F, G, H, I>(pub A, pub B, pub C, pub D, pub E, pub F, pub G, pub H, pub I);
pub type W<const N: usize> = [u64; N];
pub type R<const N: usize> = L1Map<u64, [u64; N]>;
pub type RS<const N: usize> = L1Map<u64, C2<S, [u64; N]>>;
pub type T<const N: usize> = C2<S, [u64; N]>;
pub enum Tri { A(u64), B(u64), C(M) }
pub type O = Option<u64>;
pub type OS = Option<S>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum E2 { A(bool), B(u64, F3) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum E3 { A(bool), B(u64, F2) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum F3 { X, Y, Z }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum F2 { X, Y }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum K1 { A(std::cmp::Reverse<bool>), B }
pub type U256 = ruint::Uint<256, 4>;
pub mod rement {
    use super::*;
    use std::collections::btree_map::Entry;
    pub fn take<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K) -> Option<(K, V)> { match m.entry(k) { Entry::Occupied(e) => Some(e.remove_entry()), _ => None } }
    pub fn take2<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K) -> Option<V> { match m.entry(k) { Entry::Occupied(e) => Some(e.remove()), _ => None } }
}
pub mod srch {
    use super::*;
    pub fn get<'a, K: Ord, V>(m: &'a BTreeMap<K, V>, k: &K) -> Option<&'a V> { m.get(k) }
    pub fn get_mut<'a, K: Ord, V>(m: &'a mut BTreeMap<K, V>, k: &K) -> Option<&'a mut V> { m.get_mut(k) }
    pub fn has<K: Ord, V>(m: &BTreeMap<K, V>, k: &K) -> bool { m.contains_key(k) }
}
pub fn keep_r() {
    black_box(rement::take::<u8, Box<dyn std::any::Any>> as *const ()); black_box(rement::take2::<u8, Box<dyn std::any::Any>> as *const ());
    black_box(rement::take::<bool, Box<dyn Fn()>> as *const ()); black_box(rement::take2::<bool, Box<dyn Fn()>> as *const ());
    black_box(rement::take::<F3, Box<dyn std::any::Any + Send>> as *const ()); black_box(rement::take2::<F3, Box<dyn std::any::Any + Send>> as *const ());
    black_box(rement::take::<u8, Arc<dyn std::any::Any>> as *const ()); black_box(rement::take2::<u8, Arc<dyn std::any::Any>> as *const ());
}
pub fn keep_s() {
    black_box(srch::get::<U256, Words<4>> as *const ()); black_box(srch::get_mut::<U256, Words<4>> as *const ()); black_box(srch::has::<U256, Words<4>> as *const ());
    black_box(srch::get::<E2, u64> as *const ()); black_box(srch::get_mut::<E2, u64> as *const ()); black_box(srch::has::<E2, u64> as *const ());
    black_box(srch::get::<E2, Words<5>> as *const ()); black_box(srch::get_mut::<E2, Words<5>> as *const ()); black_box(srch::has::<E2, Words<5>> as *const ());
    black_box(srch::get::<E3, u64> as *const ()); black_box(srch::get_mut::<E3, u64> as *const ()); black_box(srch::has::<E3, u64> as *const ());
    black_box(srch::get::<E3, Words<5>> as *const ()); black_box(srch::get_mut::<E3, Words<5>> as *const ()); black_box(srch::has::<E3, Words<5>> as *const ());
    black_box(srch::get::<std::cmp::Reverse<Option<bool>>, Words<3>> as *const ()); black_box(srch::get_mut::<std::cmp::Reverse<Option<bool>>, Words<3>> as *const ()); black_box(srch::has::<std::cmp::Reverse<Option<bool>>, Words<3>> as *const ());
    black_box(srch::get::<(&'static str, &'static str), ()> as *const ()); black_box(srch::get_mut::<(&'static str, &'static str), ()> as *const ()); black_box(srch::has::<(&'static str, &'static str), ()> as *const ());
    black_box(srch::get::<K1, Words<3>> as *const ()); black_box(srch::get_mut::<K1, Words<3>> as *const ()); black_box(srch::has::<K1, Words<3>> as *const ());
    black_box(srch::get::<(Bytes<32>, u64, u64), Words<8>> as *const ()); black_box(srch::get_mut::<(Bytes<32>, u64, u64), Words<8>> as *const ()); black_box(srch::has::<(Bytes<32>, u64, u64), Words<8>> as *const ());
}

pub fn i0() {
black_box(call::insert::<U256, Words<4>> as *const ()); black_box(call::tree_insert::<U256, Words<4>> as *const ());
black_box(call::insert::<E2, u64> as *const ()); black_box(call::tree_insert::<E2, u64> as *const ());
black_box(call::insert::<E2, Words<5>> as *const ()); black_box(call::tree_insert::<E2, Words<5>> as *const ());
black_box(call::insert::<E3, u64> as *const ()); black_box(call::tree_insert::<E3, u64> as *const ());
black_box(call::insert::<E3, Words<5>> as *const ()); black_box(call::tree_insert::<E3, Words<5>> as *const ());
black_box(call::insert::<std::cmp::Reverse<Option<bool>>, Words<3>> as *const ()); black_box(call::tree_insert::<std::cmp::Reverse<Option<bool>>, Words<3>> as *const ());
black_box(call::insert::<(&'static str, &'static str), ()> as *const ()); black_box(call::tree_insert::<(&'static str, &'static str), ()> as *const ());
black_box(call::insert::<K1, Words<3>> as *const ()); black_box(call::tree_insert::<K1, Words<3>> as *const ());
}
pub fn i1() {
black_box(call::insert::<(Bytes<32>, u64, u64), Words<8>> as *const ()); black_box(call::tree_insert::<(Bytes<32>, u64, u64), Words<8>> as *const ());
}
pub fn r0() {
black_box(call::tree_remove::<U256, Words<4>> as *const ());
black_box(call::tree_remove::<E2, u64> as *const ());
black_box(call::tree_remove::<E2, Words<5>> as *const ());
black_box(call::tree_remove::<E3, u64> as *const ());
black_box(call::tree_remove::<E3, Words<5>> as *const ());
black_box(call::tree_remove::<std::cmp::Reverse<Option<bool>>, Words<3>> as *const ());
black_box(call::tree_remove::<(&'static str, &'static str), ()> as *const ());
black_box(call::tree_remove::<K1, Words<3>> as *const ());
}
pub fn r1() {
black_box(call::tree_remove::<(Bytes<32>, u64, u64), Words<8>> as *const ());
}
/// A 16-byte key whose equality and order go through byte slices, as fixed-hash types do.
#[derive(Clone, Copy)]
pub struct SK(pub [u8; 16]);
impl PartialEq for SK { fn eq(&self, o: &Self) -> bool { self.0[..] == o.0[..] } }
impl Eq for SK {}
impl PartialOrd for SK { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for SK { fn cmp(&self, o: &Self) -> std::cmp::Ordering { self.0[..].cmp(&o.0[..]) } }
pub fn b0() {
black_box(from_unique_rows::<SK, u64> as *const ()); black_box(call::tree_from_rows::<SK, u64> as *const ());
black_box(call::insert::<SK, u64> as *const ()); black_box(call::tree_insert::<SK, u64> as *const ());
}
pub fn keep() {
black_box(b0 as *const ());
black_box(i0 as *const ());
black_box(i1 as *const ());
black_box(r0 as *const ());
black_box(r1 as *const ());
}
