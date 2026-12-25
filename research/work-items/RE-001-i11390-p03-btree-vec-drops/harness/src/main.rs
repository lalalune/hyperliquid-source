// Stand-in types (MIT) for four node #115 functions: <BTreeMap<K, Vec<E>> as Drop>::drop inlined into
// drop_in_place, E = 0x148 or 0x160 bytes whose field at +0x10 has an out-of-line drop.
// Only the layout is reconstructed: K is a 12-byte, 4-aligned key without drop glue, the 16-byte prefix
// of E has no drop, and the field at +0x10 (TI / UI) stands in for a large enum with its own drop glue.
// The real element types are not named here. Built with codegen-units = 2 (see ../README.md).
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct K(pub [u32; 3]);
#[repr(C)]
pub struct T(pub [u64; 2], pub TI);
pub enum IE { A(Vec<String>), B(BTreeMap<u64, String>), C(std::collections::VecDeque<String>), D(String, String, Vec<Vec<u8>>), E(Box<[String]>), F(Box<dyn std::any::Any>) }
#[repr(C)]
pub struct TI { pub e: IE, pub pad: [u64; 30] }
const _: () = assert!(std::mem::size_of::<TI>() == 0x138);
#[repr(C)]
pub struct U(pub [u64; 2], pub UI);
#[repr(C)]
pub struct UI { pub e: IE, pub pad: [u64; 33] }
const _: () = assert!(std::mem::size_of::<UI>() == 0x150);
#[inline(never)]
pub fn keep<X: ?Sized>(f: unsafe fn(*mut X)) { black_box(f); }
fn main() {
    keep(std::ptr::drop_in_place::<BTreeMap<K, Vec<T>>>);
    keep(std::ptr::drop_in_place::<BTreeMap<K, Vec<U>>>);
}

#[inline(never)]
pub fn use_iter<X>(m: BTreeMap<K, Vec<X>>) {
    for (k, v) in m { black_box(k); black_box(v.len()); std::mem::forget(v); }
}

#[inline(never)]
pub fn sink(p: *mut u8) { black_box(p); }
