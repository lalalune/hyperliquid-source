//! RE-001. Layout carriers through Entry adapted from RE-008-node115-consensus-writer-depth/cleanup.rs.
//! The collector instantiates the guard. No callback or value is constructed.
#![allow(dead_code)]

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

#[repr(C)]
pub struct Signature([u64; 8], u8);
pub enum Rows<V> {
    Small(VecDeque<([u8; 20], V)>),
    Tree(BTreeMap<[u8; 20], V>),
}
#[repr(C)]
pub struct Qc(Rows<Signature>, [u64; 5], [u8; 32]);
#[repr(C)]
pub struct Timeout(Qc, Rows<(u64, Signature)>, u64);
#[repr(C)]
pub struct Composite(Timeout, Option<Qc>);
pub enum Parent {
    Simple(Qc),
    Composite(Composite),
}

// Non-owning fields after the parent are opaque to the destructor.
#[repr(C)]
pub struct Block(Vec<[u8; 32]>, Parent, [u8; 104]);
#[repr(C)]
pub struct Entry([u8; 32], Arc<Vec<u8>>);
#[cfg(not(wide))]
pub struct Row(pub Option<Block>, pub Vec<Entry>, pub [u64; 4]);
#[cfg(wide)]
pub struct Row(pub Option<Block>, pub Vec<Entry>, pub [u64; 5]);
const _: () = {
    assert!(size_of::<Row>() == if cfg!(wide) { 440 } else { 432 });
    assert!(std::mem::offset_of!(Row, 0) == 24);
    assert!(std::mem::offset_of!(Row, 1) == 0);
    assert!(size_of::<Entry>() == 40 && std::mem::offset_of!(Entry, 1) == 32);
    assert!(size_of::<Block>() == 376 && std::mem::offset_of!(Block, 1) == 24);
};
#[no_mangle]
pub fn transform(v: Vec<Row>, f: fn(Row) -> Row) -> Vec<Row> {
    v.into_iter().map(f).collect()
}
