#![allow(dead_code)]
//! Vec<E>::clone for a 104-byte element {u64, two L1Maps of ([u8; 20], 72-byte) rows, 32 bytes} (layout-equivalent stand-in).
//! The program is compiled, never run.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// L1Map as in RE-010-i3919-exchange-l1map-row-clones: a ring of rows or a tree, tag in the ring capacity.
#[derive(Clone)]
pub enum Rep<K, V> { Small(VecDeque<(K, V)>), Big(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);
/// A second 72-byte row type, so that the two maps are distinct types with one layout (the node calls two ring clone copies).
#[derive(Clone, Copy)]
pub struct V9b([u64; 9]);
/// Declaration order is memory order.
#[derive(Clone)]
#[repr(C)]
pub struct EA { n: u64, a: L1Map<[u8; 20], [u64; 9]>, b: L1Map<[u8; 20], V9b>, h: [u8; 32] }
/// Callers: two users and an address-taken Vec clone, so that the clone stays one function and keeps its &Vec argument.
#[inline(never)] pub fn vea(v: &Vec<EA>) -> Vec<EA> { v.clone() }
#[inline(never)] pub fn wea(v: &Vec<EA>) -> (Vec<EA>, Vec<EA>) { (v.clone(), v.clone()) }
fn main() {
    black_box(vea as fn(_) -> _);
    black_box(wea as fn(_) -> _);
    black_box(<Vec<EA> as Clone>::clone as fn(&_) -> _);
}
