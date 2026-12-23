//! BTreeMap collection of (address, record) pairs: the record owns a word set, a word vector and a small map of rows.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Small ring or large tree.
pub enum Small<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
/// Field offsets are those read by the drop code of node #115; names and plain fields are stand-ins.
#[repr(C)] pub struct Body { head: Option<u64>, a: [u64; 4], words: Vec<u64>, b: [u64; 2], blocks: Option<Vec<[u64; 4]>>, c: [u64; 12] }
/// The row tag of `Second` sits in the niche of `head`, which moves its body by eight bytes.
pub enum Row { First(Body, u64), Second(Body) }
#[repr(C)] pub struct Words(Vec<u64>, u64);
pub struct Record { set: BTreeSet<u64>, words: Words, rows: Small<u64, Row> }
pub fn collect(v: Vec<([u8; 20], Record)>) -> BTreeMap<[u8; 20], Record> { v.into_iter().collect() }
pub fn ring(v: VecDeque<([u8; 20], Record)>) -> BTreeMap<[u8; 20], Record> { v.into_iter().collect() }
/// Keeps a second caller of `bulk_steal_left`, which therefore stays a function.
pub fn remove(m: &mut BTreeMap<[u8; 20], Record>, k: &[u8; 20]) -> Option<Record> { m.remove(k) }
