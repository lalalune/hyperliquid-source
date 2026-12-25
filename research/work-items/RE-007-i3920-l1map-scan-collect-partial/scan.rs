// SPDX-License-Identifier: MIT
//! Partial reconstruction of node 115 0x2cfa3f0 (564 B): collect the rows of an L1Map of u64 to
//! 16-byte values at +0x2f8 of a state, mapped by a closure that captures the state field at +0x90,
//! into an L1Map of u64 to 72-byte Meta values, returned through a 32-byte wrapper. The map helpers
//! are the L1Map::from_iter recipe of RE-001-node115-base-l1map-from-iter (probe.rs lines 1-121)
//! with inline(never) removed from from_iter. Meta, Ctx, Reg, meta() and comp::dq are layout
//! stand-ins and the names are ours. compare.py builds this file and prints the remaining diff.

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

pub enum Iter<'a, K, V> {
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    Large(std::collections::btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => rows.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

pub struct Meta {
    pub name: String,
    pub tags: Vec<String>,
    pub note: Option<String>,
}
pub struct Ctx { pub w: [u64; 4], pub names: Vec<String> }
#[repr(C)]
pub struct Reg {
    pub _p0: [u64; 18],
    pub ctx: Ctx,
    pub _p1: [u64; 0x2f8 / 8 - 18 - 7],
    pub rows: L1Map<u64, [u64; 2]>,
}
#[inline(never)]
fn meta(ctx: &Ctx, v: &[u64; 2]) -> Meta {
    Meta { name: ctx.names[v[0] as usize].clone(), tags: ctx.names.clone(), note: black_box(None) }
}
#[unsafe(no_mangle)]
pub fn scan_meta(r: &Reg) -> Option<L1Map<u64, Meta>> {
    let ctx = &r.ctx;
    Some(r.rows.iter().map(|(k, v)| (*k, meta(ctx, v))).collect())
}
pub fn keep() -> usize { black_box(scan_meta as *const () as usize) ^ black_box(comp::dq as *const () as usize) }
pub mod comp {
    use super::*;
    pub fn dq(n: usize) -> usize {
        let mut a: VecDeque<(u32, String)> = VecDeque::new();
        for i in 0..n { a.push_back((i as u32, String::new())); a.push_front((1, String::new())); }
        a.rotate_left(n / 2);
        a.make_contiguous().sort_by(|x, y| x.0.cmp(&y.0));
        a.retain(|x| x.0 > 3);
        a.truncate(5);
        let mut b: VecDeque<(u64, Vec<u8>)> = VecDeque::with_capacity(n);
        b.extend((0..n).map(|i| (i as u64, vec![1u8])));
        b.rotate_right(1); b.shrink_to_fit(); b.retain(|x| x.0 & 1 == 0);
        a.len() + b.len() + b.iter().map(|x| x.1.len()).sum::<usize>()
    }
}
