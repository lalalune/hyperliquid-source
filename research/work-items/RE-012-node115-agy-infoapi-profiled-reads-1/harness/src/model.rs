//! MIT. Layout-exact state, L1Map, reply, and out-of-line reader models for info-api Batch 1.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Local out-of-line drop stand-in (produces direct 5-byte call to drop glue).
pub struct LocalPart(pub u64);
impl Drop for LocalPart {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

/// Hybrid ordered map: VecDeque while small, BTreeMap when large.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }
}

pub struct MapIterRows<I>(pub I);
impl<I: Iterator> Iterator for MapIterRows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        MapIterRows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(key, value)| (key, value))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}

#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}

pub type Row78 = [u64; 15];
pub type Entry98 = [u64; 18];
pub type EntryB8 = [u64; 22];
pub type EntryD0 = [u64; 25];

#[repr(C)]
pub struct Chain {
    pub opaque0: [u8; 0x90],
    pub field_90: u64,
    pub opaque1: [u8; 0x1f8 - 0x98],
    pub map_1f8: L1Map<u64, Entry98>,
    pub opaque2: [u8; 0x6c8 - 0x218],
    pub map_6c8: L1Map<u64, EntryB8>,
    pub opaque3: [u8; 0x1588 - 0x6e8],
    pub map_1588: L1Map<u64, EntryD0>,
}

pub type SmallVecState = Vec<Row78>;

/// Owned four-word reply with external drop boundary.
pub struct Reply {
    pub parts: [sampler::Part; 2],
    pub rest: [u64; 2],
}

/// Owned three-word reply with external drop boundary.
pub struct Rows {
    pub parts: [sampler::Part; 2],
    pub rest: u64,
}

/// Owned 80-byte reply with single direct out-of-line drop boundary.
pub struct Reply80 {
    pub part: LocalPart,
    pub rest: [u64; 9],
}

pub struct SliceRange2<'a> {
    pub iter: std::slice::Iter<'a, Row78>,
    pub a: &'a u64,
    pub b: &'a u64,
}

pub struct MapWithChain<'a, I> {
    pub iter: I,
    pub chain: &'a Chain,
}

pub struct MapWithTwoRefs<'a, I> {
    pub iter: I,
    pub f90: &'a u64,
    pub chain: &'a Chain,
}

#[inline(always)]
fn any<T>() -> T {
    black_box(None::<T>).unwrap()
}

#[inline(never)]
pub fn reader_235d840(mut r: SliceRange2<'_>) -> Rows {
    black_box(&mut r);
    any()
}

#[inline(never)]
pub fn reader_2b91db0(mut chain: &Chain) -> Reply80 {
    black_box(&mut chain);
    any()
}

#[inline(never)]
pub fn reader_2ee5920<I>(mut it: I) -> Rows {
    black_box(&mut it);
    any()
}

#[inline(never)]
pub fn reader_2382fa0<I>(mut r: MapWithChain<'_, I>) -> Rows {
    black_box(&mut r);
    any()
}

#[inline(never)]
pub fn reader_2cfcc30<I>(mut r: MapWithTwoRefs<'_, I>) -> Reply {
    black_box(&mut r);
    any()
}
