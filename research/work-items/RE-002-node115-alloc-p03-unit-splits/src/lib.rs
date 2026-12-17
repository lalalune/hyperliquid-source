//! The rows of RE-002-node115-alloc-p03-row-layouts and more layouts read from node #115, built several times with
//! different codegen-unit counts (rebuild.py BUILDS). The unit split decides which library helpers rustc inlines.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);
type Address = Bytes<20>;
type Id = Bytes<32>;

/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair<A, B>(A, B);
#[repr(C)]
pub struct Three<A, B, C>(A, B, C);
#[repr(C)]
pub struct Four<A, B, C, D>(A, B, C, D);

/// One byte, four ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Small { A, B, C, D }
/// One byte, 22 ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wide { A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V }
/// A word-sized tag and one word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Either { A(u64), B(u64) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EitherAddress { A(u64), B(Bytes<20>) }

/// The template record of RE-008-alt-oracle-hip3-template without its readers.
pub enum TemplateRole { Standalone { side_names: [String; 2] }, Question, QuestionOutcome { parent: String } }
#[derive(Clone, Copy)]
pub enum KeywordHint { A, B, C, D, E, F, G }
pub struct Template { r: TemplateRole, n: String, d: String, k: L1Map<String, KeywordHint> }

/// A record whose destructor is too large to inline.
#[repr(C)]
pub struct Large<const WORDS: usize>(String, Vec<[u64; 4]>, Option<Box<dyn Fn()>>, Option<Vec<[u64; 6]>>, Vec<String>, Option<Vec<String>>, Vec<[u64; 2]>, Option<Box<dyn Fn()>>, [u64; WORDS]);
#[repr(C)]
pub struct Tagged<const WORDS: usize>([u64; 2], Large<WORDS>);

/// A record of WORDS words whose destructor stays out of line.
#[repr(C)]
pub struct Record<const WORDS: usize>([u64; 6], Vec<[u64; 4]>, Option<Vec<[u64; 4]>>, Option<Vec<[u64; 4]>>, Vec<u8>, [u64; WORDS]);
/// 16 plain bytes, then such a record.
#[repr(C)]
pub struct Headed<const WORDS: usize>([u64; 2], Record<WORDS>);

const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 { 0 } else { SMALL_CAPACITY_THRESHOLD }
}

/// The constructor of RE-001-node115-alt-l1map-bulk.
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) {
        return None;
    }
    Some(from_sorted_rows(rows))
}

#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}

#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > small_limit::<K, V>() {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}

/// Callers. Each map method has two or more, so that it stays a separate function.
mod call {
    use super::*;
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> { map.insert(key, value) }
    pub fn insert_again<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        black_box(1u8);
        map.insert(key, value)
    }
    pub fn entry<const N: u8, K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V, next: V) {
        black_box(N);
        *map.entry(key).or_insert(value) = next;
    }
    pub fn remove<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> Option<V> { map.remove(key) }
    pub fn remove_again<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) { black_box(map.remove(key)); }
    pub fn get<'a, K: Ord, V>(map: &'a L1Map<K, V>, key: &K) -> Option<&'a V> { map.get(key) }
    pub fn get_mut<'a, K: Ord, V>(map: &'a mut L1Map<K, V>, key: &K) -> Option<&'a mut V> { map.get_mut(key) }
    pub fn discard<K, V>(map: L1Map<K, V>) { drop(map) }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
    pub fn tree_remove<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> { tree.remove(key) }
    pub fn tree_rows<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> { tree.into_iter().collect() }
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }
    pub fn tree_from_ring<K: Ord, V>(ring: VecDeque<(K, V)>) -> BTreeMap<K, V> { ring.into_iter().collect() }
    pub fn tree_from_options<K: Ord, V>(rows: Vec<Option<(K, V)>>) -> BTreeMap<K, V> { rows.into_iter().flatten().collect() }
    pub fn ring_rows<K, V>(ring: VecDeque<(K, V)>) -> Vec<(K, V)> { ring.into_iter().collect() }
    pub fn tree_tail<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> BTreeMap<K, V> { tree.split_off(key) }
    pub fn map_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
        let mut map = L1Map::default();
        for (key, value) in rows {
            map.insert(key, value);
        }
        map
    }
}

macro_rules! rows {
    ($name:ident: $($key:ty => $value:ty;)*) => {
        pub fn $name() {
            $(
                #[cfg(not(feature = "trees"))]
                black_box(from_unique_rows::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::insert::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::insert_again::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::entry::<1, $key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::entry::<2, $key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::remove::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::remove_again::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::get::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::get_mut::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::discard::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::tree_insert::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::tree_remove::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::tree_rows::<$key, $value> as *const ());
                black_box(call::tree_from_rows::<$key, $value> as *const ());
                black_box(call::tree_from_ring::<$key, $value> as *const ());
                black_box(call::tree_from_options::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::ring_rows::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::tree_tail::<$key, $value> as *const ());
                #[cfg(not(feature = "trees"))]
                black_box(call::map_from_rows::<$key, $value> as *const ());
            )*
        }
    };
}

rows! { nested:
    Address => Three<String, L1Map<Small, BTreeSet<Address>>, [u64; 3]>;
    Address => Three<String, L1Map<Id, ()>, [u64; 3]>;
    u64 => Three<L1Map<Address, u64>, L1Map<u64, u64>, BTreeSet<Address>>;
    u32 => Three<String, L1Map<u64, [u64; 4]>, u64>;
    Either => Three<L1Map<Address, [u64; 2]>, BTreeSet<Address>, u64>;
    u64 => L1Map<(), Pair<L1Map<Address, ()>, L1Map<Address, ()>>>;
    Bytes<16> => Pair<L1Map<Address, [u64; 3]>, [u64; 3]>;
    Address => Pair<L1Map<Address, [u64; 3]>, [u64; 3]>;
    Address => Pair<L1Map<Address, [u64; 3]>, [u64; 2]>;
    Address => Pair<L1Map<Address, [u64; 3]>, u64>;
    String => Template;
    Address => L1Map<u64, [u64; 11]>;
    Address => L1Map<u64, [u64; 13]>;
    Id => Pair<L1Map<Id, ()>, L1Map<u64, bool>>;
    () => Pair<L1Map<u64, [u64; 12]>, L1Map<u64, [u64; 8]>>;
    Id => Pair<L1Map<u64, [u64; 12]>, L1Map<u64, [u64; 11]>>;
    Id => Pair<L1Map<u64, [u64; 11]>, [u64; 5]>;
    Address => Four<L1Map<u64, [u64; 8]>, u64, L1Map<u64, [u32; 3]>, [u64; 6]>;
    Id => Four<String, String, L1Map<Address, [u64; 2]>, [u64; 6]>;
}

rows! { second:
    Id => Pair<[u64; 6], Pair<BTreeMap<u64, u64>, [u64; 38]>>;
    u64 => Pair<L1Map<Address, [u64; 2]>, [u64; 15]>;
    Address => Pair<[u64; 6], L1Map<Id, Pair<L1Map<Id, ()>, L1Map<u64, bool>>>>;
    (u64, bool) => [u64; 4];
    Small => [u64; 4];
    Wide => [u64; 2];
    Address => Vec<Tagged<20>>;
    (u32, u32, i32) => Vec<Tagged<17>>;
    Id => Pair<L1Map<Id, Pair<L1Map<Id, ()>, L1Map<u64, bool>>>, [u64; 5]>;
    Id => Three<Either, [u64; 3], L1Map<Id, Pair<L1Map<u64, [u64; 12]>, L1Map<u64, [u64; 8]>>>>;
    Address => Pair<L1Map<Address, Pair<L1Map<u64, [u64; 3]>, L1Map<u64, u32>>>, u64>;
    Address => Three<[u64; 3], BTreeSet<Address>, [u64; 6]>;
    Id => [u64; 9];
    u64 => Three<Either, L1Map<Address, [u64; 2]>, BTreeSet<Address>>;
    (u64, bool) => Vec<Record<57>>;
    (u64, u8) => Vec<Record<57>>;
    Address => Vec<Headed<24>>;
    (u32, u32, i32) => Vec<Headed<21>>;
    (i32, u32, u32) => Vec<Headed<21>>;
    (u32, i32, u32) => Vec<Headed<21>>;
    (u8, Address) => u64;
    (bool, Address) => [u8; 8];
    Address => Pair<[u64; 6], Pair<BTreeSet<Address>, [u64; 3]>>;
    Address => [u64; 8];
    Address => [u64; 10];
    Address => [u64; 12];
    u64 => [u64; 8];
    Id => [u64; 5];
    u64 => [u64; 19];
    Id => [u64; 16];
    (u64, bool) => [u64; 3];
    u64 => [u64; 5];
    Address => [u32; 5];
    (u64, bool) => BTreeMap<u64, u64>;
    (u64, bool) => BTreeSet<Address>;
    Address => Pair<u64, BTreeSet<Address>>;
    Id => Pair<L1Map<u64, [u64; 11]>, [u64; 5]>;
    Id => Pair<[u64; 5], L1Map<u64, [u64; 11]>>;
    () => Pair<L1Map<u64, [u64; 12]>, L1Map<u64, [u64; 8]>>;
}

rows! { trees:
    Address => Pair<BTreeSet<Address>, u64>;
    Address => BTreeMap<u64, u64>;
    Address => BTreeMap<u64, [u64; 8]>;
    Wide => BTreeSet<Address>;
    Small => BTreeSet<Address>;
    Bytes<16> => BTreeMap<u64, u64>;
}

rows! { vectors:
    Bytes<16> => Vec<Record<57>>;
    u64 => Vec<Record<55>>;
    Address => Vec<Headed<18>>;
    Bytes<12> => Vec<Headed<15>>;
    Address => Pair<Vec<[u64; 2]>, [u64; 2]>;
    Address => Three<Either, Vec<[u64; 3]>, [u64; 8]>;
    Address => Four<Vec<[u64; 9]>, u64, Either, [u64; 4]>;
}

rows! { plain:
    Address => [u64; 13];
    (Address, Address) => ();
    Address => [u32; 5];
    u64 => [u64; 4];
    Bytes<16> => [u64; 4];
    Bytes<16> => [u64; 3];
    u64 => [u64; 5];
    Id => [u64; 2];
    Id => u64;
}

pub fn keep() {
    black_box(std::ptr::drop_in_place::<Record<24>> as *const ());
    black_box(std::ptr::drop_in_place::<Record<21>> as *const ());
    black_box(std::ptr::drop_in_place::<Large<20>> as *const ());
    black_box(std::ptr::drop_in_place::<Large<17>> as *const ());
    nested();
    second();
    trees();
    vectors();
    plain();
}
