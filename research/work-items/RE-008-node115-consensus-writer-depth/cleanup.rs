//! RE-008. Static ownership views for #115 consensus destructor prefixes.
//! No comparison program is run. Counts and offsets derive from the
//! caller FDEs and the size and alignment in each object's vtable.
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
#[repr(C)]
pub struct Entries([u64; 2], Vec<Entry>);

#[repr(C)]
pub struct Envelope(Block, Option<(Block, Qc)>);
pub trait Erased {}
impl Erased for Block {}
impl Erased for Qc {}
impl Erased for Timeout {}
impl Erased for Vec<[u8; 32]> {}
impl Erased for Arc<Envelope> {}

#[no_mangle]
pub fn erase(b: &Block, q: &Qc, t: &Timeout, v: &Vec<[u8; 32]>, a: &Arc<Envelope>) {
    std::hint::black_box((
        b as &dyn Erased,
        q as &dyn Erased,
        t as &dyn Erased,
        v as &dyn Erased,
        a as &dyn Erased,
    ));
}
#[no_mangle]
pub fn retain() {
    #[cfg(feature = "timeout-tree")]
    std::hint::black_box(
        std::ptr::drop_in_place::<BTreeMap<[u8; 20], (u64, Signature)>> as *const (),
    );
    std::hint::black_box((
        std::ptr::drop_in_place::<Parent> as *const (),
        std::ptr::drop_in_place::<Entries> as *const (),
    ));
}

#[no_mangle]
pub fn drain_qc(
    it: &mut std::collections::btree_map::IntoIter<[u8; 20], Signature>,
) -> Option<([u8; 20], Signature)> {
    it.next()
}
