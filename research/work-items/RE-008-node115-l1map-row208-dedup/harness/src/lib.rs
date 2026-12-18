//! Probe for node 115 shape f6e136b29e: Vec::<(u64, Row208)>::dedup_by as called by L1Map::from_iter
//! (3 copies, 1,002 B each). Project-authored, MIT. The row type is not named in the binary: Row208 is a
//! layout-equivalent representative (u64 key, 200-byte value whose drop frees a Vec<u64> at value+0x30 and an
//! Option<Vec<[u8; 32]>> at value+0x58). L1Map::from_iter follows RE-008-node115-staking-identity-batch-25.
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
pub struct Row208 {
    pub a: [u64; 6],
    pub list: Vec<u64>,
    pub b: [u64; 2],
    pub hashes: Option<Vec<[u8; 32]>>,
    pub c: [u64; 11],
}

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
pub fn row208_from_iter_a(it: IterA<(u64, Row208)>) -> L1Map<u64, Row208> {
    L1Map::from_iter(it)
}

#[no_mangle]
pub fn row208_from_iter_b(it: IterB<(u64, Row208)>) -> L1Map<u64, Row208> {
    L1Map::from_iter(it)
}
