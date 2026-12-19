//! `L1Map::from_iter` instances of node 115 (`base/src/l1_map`): collect the pairs, stable sort by
//! key, keep the last pair of equal keys, then store at most 64 pairs in a VecDeque and more in a
//! BTreeMap. The map algorithm is the one recovered in RE-008-node115-staking-identity-batch-25.
//! Keys, values and iterators are layout representatives; all names are ours.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::marker::PhantomData;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key32([u8; 32]);

#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
pub struct Hash16([u8; 16]);

// The node compares this key as a byte slice (a 16-byte memcmp), not as one 128-bit integer.
impl PartialEq for Hash16 {
    fn eq(&self, other: &Hash16) -> bool {
        self.0[..] == other.0[..]
    }
}

pub struct Droppy<const N: usize>([u64; N]);
impl<const N: usize> Drop for Droppy<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
    }
}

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

// An opaque iterator of N words; `next` stays out of line like the node iterators passed by pointer.
pub struct Words<const N: usize, T>([usize; N], PhantomData<T>);
impl<const N: usize, T> Iterator for Words<N, T> {
    type Item = T;
    #[inline(never)]
    fn next(&mut self) -> Option<T> {
        black_box(self);
        black_box(None)
    }
}

macro_rules! instance {
    ($call:ident, $pointer:ident, $words:literal, $key:ty, $value:ty) => {
        #[unsafe(no_mangle)]
        pub fn $call(it: Words<$words, ($key, $value)>) -> L1Map<$key, $value> {
            L1Map::from_iter(it)
        }
        #[unsafe(no_mangle)]
        pub static $pointer: fn(Words<$words, ($key, $value)>) -> L1Map<$key, $value> =
            <L1Map<$key, $value> as FromIterator<($key, $value)>>::from_iter;
    };
}

instance!(addr_u64_w9, ADDR_U64_W9, 9, Address, u64);
instance!(addr_u64_w10, ADDR_U64_W10, 10, Address, u64);
instance!(addr_u64_w11, ADDR_U64_W11, 11, Address, u64);
instance!(u64_u64_w4, U64_U64_W4, 4, u64, u64);
instance!(u64_u64_w10, U64_U64_W10, 10, u64, u64);
instance!(u64_bool_w11, U64_BOOL_W11, 11, u64, bool);
instance!(u64_16_w1, U64_16_W1, 1, u64, [u64; 2]);
instance!(u64_16_w5, U64_16_W5, 5, u64, [u64; 2]);
instance!(u64_24_w6, U64_24_W6, 6, u64, [u64; 3]);
instance!(addr_16_w11, ADDR_16_W11, 11, Address, [u64; 2]);
instance!(addr_80_w11, ADDR_80_W11, 11, Address, [u64; 10]);
instance!(key32_16_w10, KEY32_16_W10, 10, Key32, [u64; 2]);
instance!(text_16_w10, TEXT_16_W10, 10, Box<str>, [u64; 2]);
instance!(text_24_w11, TEXT_24_W11, 11, Box<str>, [u64; 3]);
instance!(u64_drop_w9, U64_DROP_W9, 9, u64, Droppy<27>);
instance!(addr_42_w20, ADDR_42_W20, 20, Address, [u8; 42]);

#[unsafe(no_mangle)]
pub fn str_u64_tree(m: BTreeMap<&'static str, u64>) -> L1Map<&'static str, u64> {
    L1Map::from_iter(m)
}
#[unsafe(no_mangle)]
pub static STR_U64_TREE: fn(BTreeMap<&'static str, u64>) -> L1Map<&'static str, u64> =
    <L1Map<&'static str, u64> as FromIterator<(&'static str, u64)>>::from_iter;
// Borrowing instances: the iterator is a mapped slice iterator and the pairs are references.
#[repr(C)]
pub struct KeyLast<const N: usize, K> {
    value: [u64; N],
    key: K,
}
#[repr(C)]
pub struct KeyFirst {
    key: Hash16,
    gap: u64,
    value: u64,
}
#[repr(C)]
pub struct KeyMiddle {
    gap: u64,
    key: u64,
    value: u64,
}

#[unsafe(no_mangle)]
pub fn ref_key_last_32(rows: &'static [KeyLast<3, u64>]) -> L1Map<&'static u64, &'static [u64; 3]> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

#[unsafe(no_mangle)]
pub fn ref_key_last_160(
    rows: &'static [KeyLast<17, Address>],
) -> L1Map<&'static Address, &'static [u64; 17]> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

#[unsafe(no_mangle)]
pub fn ref_key_first_32(rows: &'static [KeyFirst]) -> L1Map<&'static Hash16, &'static u64> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

#[unsafe(no_mangle)]
pub fn ref_key_middle_24(rows: &'static [KeyMiddle]) -> L1Map<&'static u64, &'static u64> {
    rows.iter().map(|row| (&row.key, &row.value)).collect()
}

/// Keeps every instance reachable from the linked executable.
pub fn keep() -> usize {
    let mut s = 0;
    s ^= black_box(addr_u64_w9 as *const () as usize);
    s ^= black_box(addr_u64_w10 as *const () as usize);
    s ^= black_box(addr_u64_w11 as *const () as usize);
    s ^= black_box(u64_u64_w4 as *const () as usize);
    s ^= black_box(u64_u64_w10 as *const () as usize);
    s ^= black_box(u64_bool_w11 as *const () as usize);
    s ^= black_box(u64_16_w1 as *const () as usize);
    s ^= black_box(u64_16_w5 as *const () as usize);
    s ^= black_box(u64_24_w6 as *const () as usize);
    s ^= black_box(addr_16_w11 as *const () as usize);
    s ^= black_box(addr_80_w11 as *const () as usize);
    s ^= black_box(key32_16_w10 as *const () as usize);
    s ^= black_box(text_16_w10 as *const () as usize);
    s ^= black_box(text_24_w11 as *const () as usize);
    s ^= black_box(u64_drop_w9 as *const () as usize);
    s ^= black_box(ref_key_last_32 as *const () as usize);
    s ^= black_box(ref_key_last_160 as *const () as usize);
    s ^= black_box(ref_key_first_32 as *const () as usize);
    s ^= black_box(ref_key_middle_24 as *const () as usize);
    s ^= black_box(ADDR_U64_W9 as usize);
    s ^= black_box(ADDR_U64_W10 as usize);
    s ^= black_box(ADDR_U64_W11 as usize);
    s ^= black_box(U64_U64_W4 as usize);
    s ^= black_box(U64_U64_W10 as usize);
    s ^= black_box(U64_BOOL_W11 as usize);
    s ^= black_box(U64_16_W1 as usize);
    s ^= black_box(U64_16_W5 as usize);
    s ^= black_box(U64_24_W6 as usize);
    s ^= black_box(ADDR_16_W11 as usize);
    s ^= black_box(ADDR_80_W11 as usize);
    s ^= black_box(KEY32_16_W10 as usize);
    s ^= black_box(TEXT_16_W10 as usize);
    s ^= black_box(TEXT_24_W11 as usize);
    s ^= black_box(U64_DROP_W9 as usize);
    s ^= black_box(addr_42_w20 as *const () as usize);
    s ^= black_box(ADDR_42_W20 as usize);
    s ^= black_box(str_u64_tree as *const () as usize);
    s ^= black_box(STR_U64_TREE as usize);
    s
}
