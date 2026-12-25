//! Destructor of a boxed state inside a finished thread result. Names and filler types are stand-ins; see README.md.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::ManuallyDrop;

/// Niche carriers. They only place a field; rustc orders fields of equal alignment by the size of their niche.
#[repr(u64)]
pub enum Tag64 { Only }
pub type Cap = ManuallyDrop<Vec<u8>>;
pub type MapCap = ManuallyDrop<L1Map<u64, u64>>;
#[repr(u64)]
pub enum Small { Only }

/// A field whose destructor stays a separate function.
#[repr(C)]
pub struct Owned<H, const ID: usize, const WORDS: usize> { head: H, rest: [u64; WORDS] }
#[inline(never)]
fn release<const ID: usize>(place: *mut u8) {
    if black_box(ID) == 0 { panic!() }
    black_box(place);
}
impl<H, const ID: usize, const WORDS: usize> Drop for Owned<H, ID, WORDS> {
    #[inline(never)]
    fn drop(&mut self) { release::<ID>(self as *mut Self as *mut u8) }
}
/// A field followed by plain words.
#[repr(C)]
pub struct Then<T, const WORDS: usize> { value: T, rest: [u64; WORDS] }
/// A field after plain words.
#[repr(C)]
pub struct After<const WORDS: usize, T> { head: Tag64, before: [u64; WORDS], value: T }

type Votes = (L1Map<[u8; 20], u64>, L1Map<u64, u64>);
pub struct Exchange {
    f0000: Owned<Tag64, 1, { 0xba0 / 8 - 1 }>,
    f1fa0: Vec<Owned<Cap, 2, { 0x200 / 8 - 3 }>>,
    f1fb8: Vec<Owned<Cap, 3, { 0x120 / 8 - 3 }>>,
    f1fd0: Owned<Cap, 4, { 0x168 / 8 - 3 }>,
    f2138: Owned<Cap, 5, { 0x90 / 8 - 3 }>,
    f26c8: Then<(BTreeMap<u64, u64>, std::num::NonZeroU8), 9>,
    f0ba0: Owned<Tag64, 6, { 0x1e8 / 8 - 1 }>,
    f23e8: Owned<MapCap, 7, { 0x80 / 8 - 4 }>,
    f0d88: Owned<Tag64, 8, { 0x380 / 8 - 1 }>,
    f21c8: Owned<Cap, 9, { 0x58 / 8 - 3 }>,
    f2468: L1Map<[u8; 20], String>,
    f2488: L1Map<[u8; 20], [u64; 3]>,
    f24a8: Then<L1Map<u64, (Option<Vec<[u64; 3]>>, u64)>, 2>,
    f1108: Owned<Tag64, 10, { 0xbc8 / 8 - 1 }>,
    f2220: Owned<Cap, 11, { 0x38 / 8 - 3 }>,
    f24d8: L1Map<u64, [u64; 6]>,
    f24f8: L1Map<[u64; 3], (BTreeMap<u32, u32>, u64)>,
    f2518: L1Map<[u64; 2], [u64; 8]>,
    f2538: Then<L1Map<Owned<Tag64, 12, 29>, Votes>, 5>,
    f2580: L1Map<[u8; 20], [u8; 21]>,
    f25a0: Owned<MapCap, 13, { 0x78 / 8 - 4 }>,
    f2730: Owned<Option<std::ptr::NonNull<u8>>, 14, { 0x28 / 8 - 1 }>,
    f1cd0: Then<After<1, L1Map<[u64; 2], [u64; 4]>>, { (0x68 - 0x30) / 8 }>,
    f2618: Then<L1Map<u64, [u64; 3]>, { (0x26c8 - 0x2638) / 8 }>,
    f2258: VecDeque<([u64; 2], Vec<[u64; 12]>)>,
    f1d38: Owned<Tag64, 15, { 0xb0 / 8 - 1 }>,
    f2278: Owned<Cap, 16, { 0xb8 / 8 - 3 }>,
    f2330: Owned<Cap, 17, { 0xb8 / 8 - 3 }>,
    f1de8: Owned<Tag64, 18, { 0x1b8 / 8 - 1 }>,
    f2758: Then<Option<Box<dyn Any + Send>>, 8>,
}
macro_rules! at { ($($f:ident $o:expr),*) => { $(const _: () = assert!(std::mem::offset_of!(Exchange, $f) == $o);)* }; }
at!(f0000 0, f0ba0 0xba0, f0d88 0xd88, f1108 0x1108, f1cd0 0x1cd0, f1d38 0x1d38, f1de8 0x1de8, f1fa0 0x1fa0, f1fb8 0x1fb8, f1fd0 0x1fd0,
    f2138 0x2138, f21c8 0x21c8, f2220 0x2220, f2258 0x2258, f2278 0x2278, f2330 0x2330, f23e8 0x23e8, f2468 0x2468, f2488 0x2488, f24a8 0x24a8,
    f24d8 0x24d8, f24f8 0x24f8, f2518 0x2518, f2538 0x2538, f2580 0x2580, f25a0 0x25a0, f2618 0x2618, f26c8 0x26c8, f2730 0x2730, f2758 0x2758);
const _: () = assert!(size_of::<Exchange>() == 0x27a8);

/// 68 variants, 72 bytes: tag 68 marks the boxed state.
pub enum Failure {
    Text(String),
    Two(String, String),
    List(Vec<String>, u64, u64, u64, u64, u64),
    Cause(Box<u64>, String),
    Words(u8, [u64; 8]),
    Nested(u8, Vec<Vec<String>>, Option<String>),
    Lists(Vec<Vec<u8>>, Vec<Option<String>>),
    A0, A1, A2, A3, A4, A5, A6, A7, A8,  B1, B2, B3, B4, B5, B6, B7, B8, B9, C0, C1, C2, C3, C4, C5, C6, C7, C8, C9, D0, D1, D2, D3, D4, D5, D6, D7, D8, D9, E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, F0, F1, F2, F3, F4, F5, F6, F7, F8, F9, G0, G1, G2,
}
#[repr(C)]
pub struct Loaded { state: Result<Box<Exchange>, Failure>, text: String }
const _: () = assert!(std::mem::offset_of!(Loaded, text) == 0x48);
type Finished = Option<std::thread::Result<Loaded>>;

/// Another reader of the trees whose iterator step stays a separate function.
#[inline(never)]
fn read<const N: u8, K, V>(tree: BTreeMap<K, V>) {
    for row in tree { black_box(&row); black_box(N); }
}
macro_rules! read { ($($k:ty, $v:ty;)*) => { $( black_box(read::<1, $k, $v> as *const ()); black_box(read::<2, $k, $v> as *const ()); )* }; }

pub fn keep() {
    black_box(core::ptr::drop_in_place::<Failure> as *const ());
    read! { u64, u64; [u8; 20], String; [u8; 20], [u64; 3]; u64, (Option<Vec<[u64; 3]>>, u64); u64, [u64; 6]; u64, [u64; 3]; Owned<Tag64, 12, 29>, Votes; }
    black_box(core::ptr::drop_in_place::<Finished> as *const ());
    black_box(core::ptr::drop_in_place::<Vec<Finished>> as *const ());
}
