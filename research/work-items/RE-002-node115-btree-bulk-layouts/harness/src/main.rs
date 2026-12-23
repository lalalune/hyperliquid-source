//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
//! `BTreeMap::from_iter` over vectors of the row layouts that the node bulk-loads.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Small sorted ring or large tree; the ring capacity is the niche of the tag.
pub enum Small<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }

/// Votes of one digest: two maps of 72-byte rows, by 32-byte and by 20-byte key.
pub struct Votes { by_digest: Small<[u64; 4], [u64; 9]>, by_user: Small<[u8; 20], [u64; 9]> }

/// Field offsets are those read by the drop code of node #115; names and plain fields are stand-ins.
#[repr(C)] pub struct Body { head: Option<u64>, a: [u64; 4], words: Vec<u64>, b: [u64; 2], blocks: Option<Vec<[u64; 4]>>, c: [u64; 12] }
/// The row tag of `Second` sits in the niche of `head`, which moves its body by eight bytes.
pub enum Row { First(Body, u64), Second(Body) }
#[repr(C)] pub struct Words(Vec<u64>, u64);
pub struct Record { set: BTreeSet<u64>, words: Words, rows: Small<u64, Row> }

pub fn votes(v: Vec<([u8; 32], Votes)>) -> BTreeMap<[u8; 32], Votes> { v.into_iter().collect() }
pub fn records(v: Vec<([u8; 20], Record)>) -> BTreeMap<[u8; 20], Record> { v.into_iter().collect() }

/// Further owners of the same maps: with them the shared helpers stay functions, and the crate is large enough
/// for rustc to keep the library modules in units of their own.
macro_rules! owners { ($($m:ident $k:ty, $v:ty;)*) => { $(pub mod $m { use super::*;
    pub fn drop_small(v: Small<$k, $v>) { drop(v) }
    pub fn drop_tree(v: BTreeMap<$k, $v>) { drop(v) }
    pub fn walk(v: BTreeMap<$k, $v>) { for r in v { black_box(r); } }
    pub fn load(v: Vec<($k, $v)>) -> BTreeMap<$k, $v> { v.into_iter().collect() }
    pub fn keep() { black_box((drop_small as fn(_), drop_tree as fn(_), walk as fn(_), load as fn(_) -> _)); }
})* fn keep() { $($m::keep();)* } } }
owners! {
    digest_rows [u64; 4], [u64; 9];
    user_rows [u8; 20], [u64; 9];
    word_rows u64, Row;
    digest_votes [u8; 32], Votes;
    user_records [u8; 20], Record;
    word_words u64, u64;
    word_text u64, String;
    user_text [u8; 20], String;
    text_word String, u64;
    text_text String, String;
    user_word [u8; 20], u64;
    pair_word (u64, u64), u64;
}
pub fn drop_votes(v: Votes) { drop(v) }
pub fn drop_record(v: Record) { drop(v) }

fn main() {
    black_box(votes as fn(_) -> _);
    black_box(records as fn(_) -> _);
    black_box((drop_votes as fn(_), drop_record as fn(_)));
    keep();
}
