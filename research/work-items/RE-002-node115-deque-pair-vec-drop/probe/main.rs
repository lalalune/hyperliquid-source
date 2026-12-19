// Final crate of the probe, compiled by build.sh and never run. Layout stand-ins for node #115 rows of a map that
// is either a ring buffer of pairs or a B-tree map, nested twice. Names do not matter, only size, alignment,
// niche and drop glue.
#![allow(non_camel_case_types, dead_code)]
use dep::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::atomic::AtomicPtr;

// bytes::Bytes representation: vtable reference, pointer, length, shared data word; vtable slot 4 (+0x20) drops it.
pub struct BytesVtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
pub struct Bytes { pub vtable: &'static BytesVtable, pub ptr: *const u8, pub len: usize, pub data: AtomicPtr<()> }
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }
}
// Explicitly tagged result (tag word at +0) whose first variant holds a word and a Bytes (+0x10).
pub enum Out { Ok(u64, Bytes), Err([u64; 5]) }
// The map: a VecDeque of pairs, or (capacity niche) a B-tree map.
pub enum Small<K, V> { Deque(VecDeque<(K, V)>), Map(BTreeMap<K, V>) }
// Inner pair (Bytes, (u64, Out)) is 0x58 bytes; the outer pair ([u8; 20], V1) is 0x38 bytes, V1 at +0x18.
pub type V1 = Small<Bytes, (u64, Out)>;
pub type T = ([u8; 20], V1);

// Taking the address keeps an out-of-line function, as the node has.
pub fn keep<X>() { black_box(std::ptr::drop_in_place::<X> as unsafe fn(*mut X)); }

// Other consumers of the inner B-tree map keep drop_in_place::<btree_map::IntoIter<..>> out of line; then
// <BTreeMap as Drop>::drop inlines into the row drop, as in the node's slice drop 0x24af750.
#[inline(never)]
pub fn eat(m: BTreeMap<Bytes, (u64, Out)>) { for x in m { black_box(x); } }
#[inline(never)]
pub fn eat2(m: BTreeMap<Bytes, (u64, Out)>) { for x in m.into_iter().rev() { black_box(x); } }
// The node converts a ring of outer pairs into a B-tree map (0x23af940 calls 0x2344d70).
#[inline(never)]
pub fn to_map(d: VecDeque<T>) -> BTreeMap<[u8; 20], V1> { d.into_iter().collect() }
#[inline(never)]
pub fn to_vec(d: VecDeque<T>) -> Vec<T> { d.into_iter().collect() }

fn main() {
    eat(black_box(BTreeMap::new()));
    eat2(black_box(BTreeMap::new()));
    keep::<Small<[u8; 20], V1>>();
    keep::<Vec<T>>();
    black_box(to_vec(black_box(VecDeque::new())));
    keep_config();
    black_box(to_map(black_box(VecDeque::new())));
}
