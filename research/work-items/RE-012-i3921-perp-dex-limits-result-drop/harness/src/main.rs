//! Static model of the perpDexLimits result destructor (MIT). None of the probe code runs.
//! The five result types of RE-012-info-result-unwind-115 stay as company: with no
//! other user, the ActionError destructor is inlined (779 B instead of 532 B).
use myinner::error::ActionError;
use std::hint::black_box;
use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
// Opaque owning payloads. Only stride and whether element drop can unwind
// are inputs here. The boxed field does not identify a node vtable.
pub struct Row<const N: usize>([u64; N], Box<dyn Send>);
#[repr(C)]
pub struct Nested<const N: usize>([u64; N], String, Vec<String>, Box<dyn Send>);
fn retain<T>() {
    black_box(drop_in_place::<Result<T, ActionError>> as unsafe fn(*mut Result<T, ActionError>));
}
#[repr(C)]
pub struct Open(String, [u64; 8]);
#[repr(C)]
pub struct Position([u64; 4], String, [u64; 11]);
#[repr(C)]
// The tail forces an explicit result tag. Its actual size is unknown.
pub struct State(Vec<Position>, [u64; 14]);
// Result of the perpDexLimits query (0x297b8c0). The node writes
// i64::MIN + 1 at +8 for the Main DEX (None here). Otherwise the capacity
// word selects the ring of 32-byte (String, u64) rows, and i64::MIN the
// B-tree: the L1Map shape of src/node115-info-margin-table-view. The key and
// value types are stand-ins with the observed layout (String key, plain u64).
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
fn main() {
    retain::<Option<L1Map<String, u64>>>();
    retain::<Vec<Open>>();
    retain::<State>();
    retain::<Vec<Nested<13>>>();
    retain::<Option<Vec<Nested<26>>>>();
    retain::<Option<Vec<Row<41>>>>();
}
