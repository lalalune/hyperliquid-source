//! Drop-glue and Drop-element sort probes (project-authored, MIT).
//! Each `keep::<T>()` takes a fn pointer to `core::ptr::drop_in_place::<T>` so the
//! compiler emits the standalone drop glue for `T`; no unsafe code is used.
use core::hint::black_box;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use crate::{B, Q, W};

#[repr(C)]
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct S<const N: usize> {
    pub s: String,
    pub q: [u64; N],
}

impl<const N: usize> Default for S<N> {
    fn default() -> Self { Self { s: String::new(), q: [0; N] } }
}

/// Heavier Drop element layouts (out-of-line `<Vec<T> as Drop>::drop` in driftsort_main).
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct HV<const N: usize>(pub Vec<String>, pub [u64; N]);
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct HS2<const N: usize>(pub String, pub String, pub [u64; N]);
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone)]
pub struct HS3<const N: usize>(pub String, pub String, pub String, pub [u64; N]);

#[inline(never)]
pub fn sd<T: Ord>(mut v: Vec<T>) {
    v.sort();
    black_box(v);
}

#[inline(never)]
pub fn keep<T>() {
    let f: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(f);
}

macro_rules! keep_all {
    ($($t:ty),* $(,)?) => { $( keep::<$t>(); )* };
}

pub fn run(n: usize) {
    sd(vec![B::<22>([0; 22]); n]);
    sd(vec![B::<62>([0; 62]); n]);
    sd(vec![B::<56>([0; 56]); n]);
    sd(vec![S::<0>::default(); n]);
    sd(vec![S::<1>::default(); n]);
    sd(vec![S::<2>::default(); n]);
    sd(vec![S::<5>::default(); n]);
    sd(vec![S::<6>::default(); n]);
    sd(vec![S::<7>::default(); n]);
    sd(vec![HV::<0>(Vec::new(), [0; 0]); n]);
    sd(vec![HV::<1>(Vec::new(), [0; 1]); n]);
    sd(vec![HV::<2>(Vec::new(), [0; 2]); n]);
    sd(vec![HV::<5>(Vec::new(), [0; 5]); n]);
    sd(vec![HV::<6>(Vec::new(), [0; 6]); n]);
    sd(vec![HV::<7>(Vec::new(), [0; 7]); n]);
    sd(vec![HS2::<2>(String::new(), String::new(), [0; 2]); n]);
    sd(vec![HS2::<3>(String::new(), String::new(), [0; 3]); n]);
    sd(vec![HS2::<4>(String::new(), String::new(), [0; 4]); n]);
    sd(vec![HS3::<0>(String::new(), String::new(), String::new(), [0; 0]); n]);
    sd(vec![HS3::<1>(String::new(), String::new(), String::new(), [0; 1]); n]);
    keep_all!(
        String, Vec<u8>, Vec<u16>, Vec<u32>, Vec<u64>, Vec<u128>, Vec<Q<2>>, Vec<Q<3>>, Vec<Q<4>>,
        Vec<Q<5>>, Vec<Q<6>>, Vec<Q<7>>, Vec<Q<8>>, Vec<W<3>>, Vec<W<5>>, Vec<B<20>>, Vec<B<32>>,
        Vec<String>, Vec<Vec<u8>>, Vec<Vec<u64>>, Vec<Vec<String>>, Vec<Option<String>>,
        Vec<(String, String)>, Vec<(String, u64)>, Vec<(u64, String)>, Vec<S<1>>, Vec<S<2>>, Vec<S<3>>,
        Option<String>, Option<Vec<u64>>, Option<Vec<String>>, Option<Box<str>>, Box<str>, Box<[u8]>,
        Box<[u64]>, Box<[String]>, (String, String), (String, String, String), [String; 2],
        VecDeque<u64>, VecDeque<Q<2>>, VecDeque<Q<3>>, VecDeque<Q<4>>, VecDeque<String>, VecDeque<(String, u64)>,
        BTreeMap<u64, u64>, BTreeMap<String, u64>, BTreeMap<u64, String>, BTreeMap<String, String>,
        BTreeMap<Q<2>, Q<2>>, BTreeMap<u64, Vec<u64>>, BTreeMap<String, Vec<u64>>, BTreeMap<u64, BTreeMap<u64, u64>>,
        BTreeSet<u64>, BTreeSet<String>, BTreeSet<Q<2>>, BTreeSet<Q<4>>,
        Arc<str>, Arc<String>, Arc<Vec<u8>>, Arc<[u8]>, Option<Arc<str>>,
        Box<dyn std::any::Any + Send>, Box<dyn std::error::Error + Send + Sync>, Box<dyn Fn() + Send + Sync>,
        Result<String, String>, Result<Vec<u8>, String>, Result<u64, String>, Result<String, std::io::Error>,
        std::io::Error, Option<std::io::Error>, Result<(), std::io::Error>, Result<Vec<u8>, std::io::Error>,
    );
}
