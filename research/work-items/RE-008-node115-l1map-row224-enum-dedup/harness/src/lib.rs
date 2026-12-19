//! Probe for the node 115 bodies 0x3d9a220 and 0x5b2c380 (1,239 B each): Vec::<(u64, Row216)>::dedup_by as
//! called by L1Map::from_iter. Project-authored, MIT. The row type is not named in the binary: Row216 is a
//! layout-equivalent representative of the 216-byte value. The binary's drop of a removed row compares the dword
//! at value+0 with 2: equal frees a Vec<u64> at value+0x38 and an Option<Vec<[u8; 32]>> at value+0x60, any other
//! value frees the same two fields at value+0x30 and value+0x58. Here that is a u32-tagged enum with one variant
//! of each layout, the tag-2 variant declared first. L1Map::from_iter follows
//! RE-008-node115-staking-identity-batch-25; the harness is RE-008-node115-l1map-row208-dedup's.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;
pub use up as _up;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_vec(vec)
    }
}

#[repr(C)]
pub struct Plain {
    pub a: [u64; 5],
    pub list: Vec<u64>,
    pub b: [u64; 2],
    pub hashes: Option<Vec<[u8; 32]>>,
    pub c: [u64; 13],
}

#[repr(C)]
pub struct Shifted {
    pub a: [u64; 6],
    pub list: Vec<u64>,
    pub b: [u64; 2],
    pub hashes: Option<Vec<[u8; 32]>>,
    pub c: [u64; 12],
}

#[repr(u32)]
pub enum Row216 {
    C(Shifted) = 2,
    A(Plain) = 0,
}

const _: () = assert!(std::mem::size_of::<Row216>() == 216);
const _: () = assert!(std::mem::size_of::<(u64, Row216)>() == 0xe0);

macro_rules! def_iter {
    ($name:ident) => {
        #[repr(C)]
        pub struct $name<T>([usize; 9], PhantomData<T>);
        impl<T> Iterator for $name<T> {
            type Item = T;
            #[inline(never)]
            fn next(&mut self) -> Option<T> {
                black_box(self);
                black_box(None)
            }
        }
    };
}
def_iter!(IterA);
def_iter!(IterB);

#[no_mangle]
pub fn row224_enum_from_iter_a(it: IterA<(u64, Row216)>) -> L1Map<u64, Row216> {
    L1Map::from_iter(it)
}

#[no_mangle]
pub fn row224_enum_from_iter_b(it: IterB<(u64, Row216)>) -> L1Map<u64, Row216> {
    L1Map::from_iter(it)
}
