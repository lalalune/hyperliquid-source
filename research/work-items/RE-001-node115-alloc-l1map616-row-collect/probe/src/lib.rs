//! Copied from RE-002-node115-rust-core-l1map616-driftsort/probe/src/lib.rs; the only addition is collect_rows
//! (Vec::from_iter over Map<vec_deque::IntoIter<(K, V)>, identity>) in roots. Original header:
//! Layout stand-ins for L1Map rows, copied from RE-001-node115-foundation-map-wide/layouts.rs. Changes: the 616-byte
//! rows use the Observer layout of RE-001-node115-foundation-bucket-run/guardenv.rs as value (CASE004, CASE005) and a
//! nested fieldless enum key is added (CASE008); CASE009 and the DL statics keep DailyLiner drop glue out of line in
//! every unit (build devices, not claims about node 115). Comparison shapes only.
#![allow(dead_code)]
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hint::black_box;
#[inline(never)]
fn roots<K: Ord + 'static, V: 'static>() {
    black_box(std::ptr::drop_in_place::<VecDeque<(K, V)>> as *const ());
    black_box(std::ptr::drop_in_place::<node115_base::daily_liner::DailyLiner> as *const ());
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
    black_box(<Vec<(K, V)> as FromIterator<(K, V)>>::from_iter::<std::collections::vec_deque::IntoIter<(K, V)>> as fn(_) -> _);
    black_box(collect_rows::<K, V> as fn(_) -> _);
    black_box(extend_rows::<K, V> as fn(_, _) -> _);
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
mod guardenv {
#[repr(C)]
pub struct Data {
    pub secondary: Option<f64>,
    pub state: [u64; 3],
    pub name: String,
    pub q: std::collections::VecDeque<f64>,
    pub r: Vec<f64>,
    pub counts: [u64; 2],
    pub sum: f64,
    pub maximum: f64,
    pub first: Option<node115_base::daily_liner::DailyLiner>,
    pub second: Option<node115_base::daily_liner::DailyLiner>,
    pub other: [u64; 8],
}
#[repr(C)]
pub struct Observer {
    pub data: Data,
    pub limit: u64,
    pub tail: [u64; 4],
}
}
use guardenv::Observer;
macro_rules! retain {
    ($($id:ident : $k:ty, $v:ty;)*)=>{
        $(
        #[allow(non_snake_case)]
        mod $id {
            use super::*;
            pub(super) static ENTRY:for<'a> fn(&'a mut L1Map<$k,$v>,$k)-> Entry<'a,$k,$v> = L1Map::entry;
            pub(super) static DL: unsafe fn(*mut node115_base::daily_liner::DailyLiner) = std::ptr::drop_in_place::<node115_base::daily_liner::DailyLiner>;
        }
        )*
        pub fn run() {
            black_box(std::ptr::drop_in_place::<node115_base::daily_liner::DailyLiner> as *const ());
            $(
            black_box(&$id::ENTRY);
            black_box(&$id::DL);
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
    CASE004: Six,Observer;
    CASE005: u64,Observer;
    CASE006: Nine,Row<u8,Pair<19>>;
    CASE007: [u8;32],Row<[u64;4],Pair<36>>;
    CASE008: Outer,Observer;
    CASE009: u64,node115_base::daily_liner::DailyLiner;
}
/// Vec<(K, V)>::from_iter over a by-value map of a VecDeque IntoIter (the 639-byte bodies 0x5b70a70, 0x5b76df0, 0x5b88160).
#[inline(never)]
pub fn collect_rows<K, V>(d: VecDeque<(K, V)>) -> Vec<(K, V)> {
    d.into_iter().map(|row| row).collect()
}
/// Vec::extend from a VecDeque: a second user of the VecDeque IntoIter fold (build device).
#[inline(never)]
pub fn extend_rows<K, V>(v: &mut Vec<(K, V)>, d: VecDeque<(K, V)>) {
    v.extend(d)
}
