//! Owning iterator over an L1Map: a sorted ring while the map is small, a B-tree once it is large.
//! The #115 vote_global executors drop such iterators. The types below are named by their layout; the
//! node's own names for them are not known.
use std::collections::{btree_map, vec_deque};

pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(tree) => tree.next(),
        }
    }
}

/// `T` with B words before it and A words after it.
#[repr(C)]
pub struct At<const B: usize, T, const A: usize>(pub [u64; B], pub T, pub [u64; A]);
#[repr(C)]
pub struct Two<const B: usize, T, const M: usize, U, const A: usize>(pub [u64; B], pub T, pub [u64; M], pub U, pub [u64; A]);
/// 48 bytes. `next` writes 2 to the first word for `None`, so that word is a tag with the values 0 and 1.
#[repr(C)]
pub struct Text48(pub Option<u64>, pub Option<String>, pub u64);
type Address = [u8; 20];

type Next<I, K, V> = fn(&mut I) -> Option<(K, V)>;
/// The drop glue, and `next` as its natural companion. The B-tree's `next_back` is here because rustc only
/// gives `dying_next`, which the drop glue calls, the target's block order when both ends are compiled.
type Uses<K, V> = (unsafe fn(*mut IntoIter<K, V>), Next<IntoIter<K, V>, K, V>, Next<btree_map::IntoIter<K, V>, K, V>);

macro_rules! drops {
    ($($n:ident: $k:ty, $v:ty;)*) => {
        $(static $n: Uses<$k, $v> = (std::ptr::drop_in_place, Iterator::next, DoubleEndedIterator::next_back);)*
        pub fn keep() {
            $(std::hint::black_box(&$n);)*
        }
    };
}
drops! {
    A417_1: String, u8;
    A417_8: String, u64;
    A417_4: String, u32;
    A417_120: u64, At<2, String, 10>;
    A421_8: u64, Vec<[u64; 2]>;
    A421_4: u32, Vec<[u64; 2]>;
    A425_104: Address, At<2, Vec<[u64; 3]>, 8>;
    A425_80: Address, At<0, Vec<[u64; 9]>, 7>;
    A433: u64, At<1, String, 0>;
    A436: u64, At<10, String, 3>;
    A437: Address, Vec<[u64; 2]>;
    A437_8: Address, Vec<u64>;
    A449: String, [u64; 2];
    A456: Address, Vec<[u64; 19]>;
    A473: Address, Vec<[u64; 9]>;
    A257: u64, Two<6, Vec<u64>, 2, Option<Vec<[u64; 4]>>, 11>;
    A220: u8, Text48;
    A277: String, Text48;
    A225: Address, At<0, Option<Vec<[u64; 2]>>, 2>;
    A258: String, At<0, String, 1>;
    A272: String, String;
    A272O: String, Option<String>;
    // No destructors: only the sizes of key and value show.
    P16A: u64, u8;
    P16: u64, u64;
    P20: Address, ();
    P21: Address, u8;
    P22: Address, [u8; 2];
    P24: u64, [u64; 2];
    P24A: Address, u32;
    P32A: Address, u64;
    P32: [u64; 3], u64;
    P33: [u8; 32], u8;
    P40A: Address, [u64; 2];
    P40: [u64; 4], u64;
    P56A: Address, [u64; 4];
    P56: [u64; 2], [u64; 5];
    P72: u64, [u64; 8];
    P88: u64, [u64; 10];
    P96A: Address, [u64; 9];
    P104: [u8; 32], [u64; 9];
}
