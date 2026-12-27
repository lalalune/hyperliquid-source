//! Emptied times are taken out of a ring of (time, queued rows). Compiled, never run.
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
type Row<K> = (K, Vec<Queued>);
pub fn r1<K>(m: &mut VecDeque<Row<K>>) { m.retain(|(_, v)| !v.is_empty()) }
fn main() {
    b(r1::<Time> as fn(&mut VecDeque<Row<Time>>));
    // the other users of the row drop, so that it stays out of line as in the node
    b(std::ptr::drop_in_place::<Row<Time>> as unsafe fn(*mut Row<Time>)); b(std::ptr::drop_in_place::<VecDeque<Row<Time>>> as unsafe fn(*mut VecDeque<Row<Time>>));
}
