//! Layout stand-ins for L1Map rows, copied from RE-001-node115-foundation-map-wide/layouts.rs with one added case
//! (CASE008, a nested fieldless enum key). Comparison shapes only. Opaque fields describe sizes and drop behavior.
#![allow(dead_code)]
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;
#[inline(never)]
fn roots<K: Ord + 'static, V: 'static>() {
    black_box(std::ptr::drop_in_place::<VecDeque<(K, V)>> as *const ());
    black_box(Entry::<'static, K, V>::or_insert as fn(_, _) -> _);
    black_box(OccupiedEntry::<'static, K, V>::remove_entry as fn(_) -> _);
    black_box(L1Map::<K, V>::insert as fn(&mut _, _, _) -> _);
    black_box(L1Map::<K, V>::entry as for<'a> fn(&'a mut _, _) -> Entry<'a, K, V>);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert as fn(_, _) -> _);
    black_box(btree_map::VacantEntry::<'static, K, V>::insert_entry as fn(_, _) -> _);
    black_box(BTreeMap::<K, V>::insert as fn(&mut _, _, _) -> _);
    black_box(VecDeque::<(K, V)>::insert as fn(&mut _, _, _) -> _);
    black_box(VecDeque::<(K, V)>::push_back as fn(&mut _, _) -> _);
    black_box(VecDeque::<(K, V)>::push_front as fn(&mut _, _) -> _);
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Six {
    A,
    B,
    C,
    D,
    E,
    F,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Nine {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Inner { A, B, C, D, E, F, G, H, I, J }
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Mid { A(Inner), B, C, D, E, F, G, H, I }
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Outer { A(Mid), B, C, D, E }
struct Pair<const N: usize>(L1Map<u64, u64>, L1Map<u64, u64>, [u64; N]);
struct WithMap<const N: usize>(L1Map<u64, u64>, [u64; N]);

#[repr(u64)]
enum Flag {
    A,
    B,
}
#[repr(u64)]
enum Tag {
    A,
    Empty = 134,
}
#[repr(C)]
struct Flat<T, const N: usize>(T, L1Map<u64, u64>, L1Map<u64, u64>, [u64; N]);
#[repr(C)]
struct Row<K, T>(Vec<K>, T);
macro_rules! retain {
    ($($id:ident : $k:ty, $v:ty;)*)=>{
        $(
        #[allow(non_snake_case)]
        mod $id {
            use super::*;
            pub(super) static ENTRY:for<'a> fn(&'a mut L1Map<$k,$v>,$k)-> Entry<'a,$k,$v> = L1Map::entry;
        }
        )*
        pub fn run() {
            $(
            black_box(&$id::ENTRY);
            roots::<$k,$v>();
            )*
        }
    };
}
retain! {
    CASE000: (), WithMap<1>;
    CASE001: (), WithMap<4>;
    CASE002: (), Pair<0>;
    CASE003: (),Flat<Tag,25>;
    CASE004: Six,Flat<Flag,67>;
    CASE005: u64,Flat<Flag,67>;
    CASE006: Nine,Row<u8,Pair<19>>;
    CASE007: [u8;32],Row<[u64;4],Pair<36>>;
    CASE008: Outer,Flat<Flag,67>;
}
