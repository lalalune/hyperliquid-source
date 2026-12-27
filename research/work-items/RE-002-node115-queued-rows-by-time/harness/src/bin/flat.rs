//! The queued rows of every time of a ring-or-tree map, moved into one vector. Compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("../inc/l1.rs");
/// Stands for the action inside a row: a tagged union with owned parts in most variants, so that its drop glue is one large function.
pub enum Action {
    Order(Vec<[u64; 12]>, String), Cancel(Vec<[u64; 2]>), CancelByCloid(Vec<[u8; 24]>), Modify(Box<[u64; 14]>, String), Batch(Vec<Vec<u64>>), Named(String, String, u64),
    Multi(Box<Action>, Vec<[u8; 65]>, String), Tree(BTreeMap<u64, String>), Wide([u64; 32]), Texts(Vec<String>), Pair(Box<String>, Box<Vec<String>>), Empty,
}
const _: () = assert!(size_of::<Action>() == 0x108);
/// 0x148 bytes; the first word is 0 or 1, the action starts at 0x10.
#[repr(C)]
pub struct Queued { nonce: Option<u64>, action: Action, rest: [u64; 6] }
const _: () = assert!(size_of::<Queued>() == 0x148);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { date: i32, secs: u32, frac: u32 }
type Map<K> = L1Map<K, Vec<Queued>>;
pub fn g1<K>(m: Map<K>) -> Vec<Queued> { m.into_iter().flat_map(|(_, v)| v).collect() }
fn main() { b(g1::<Time> as fn(Map<Time>) -> _); }
