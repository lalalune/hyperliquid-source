#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::ops::ControlFlow;

#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => it.next(),
        }
    }
}

pub struct L1MapIterWrap<'a, K, V>(pub L1MapIter<'a, K, V>);

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }
    #[inline(never)]
    pub fn iter_wrap(&self) -> L1MapIterWrap<'_, K, V> {
        L1MapIterWrap(self.iter())
    }
}

#[inline(never)]
fn run_try_fold<I, F>(it: &mut I, f: F) -> ControlFlow<()>
where
    I: Iterator,
    F: FnMut((), I::Item) -> ControlFlow<()>,
{
    let fp: fn(&mut I, (), F) -> ControlFlow<()> = Iterator::try_fold;
    black_box(fp)(it, (), f)
}

#[inline(never)]
fn run_try_fold_ref<'b, I, F>(it: &mut I, f: &'b mut F) -> ControlFlow<()>
where
    I: Iterator,
    F: FnMut((), I::Item) -> ControlFlow<()>,
{
    let fp: fn(&mut I, (), &'b mut F) -> ControlFlow<()> = Iterator::try_fold;
    black_box(fp)(it, (), f)
}

fn main() {
    let fp_iter_32: for<'a> fn(&'a L1Map<[u8; 20], Time>) -> L1MapIterWrap<'a, [u8; 20], Time> = L1Map::iter_wrap;
    let fp_iter_12: for<'a> fn(&'a L1Map<(), Time>) -> L1MapIterWrap<'a, (), Time> = L1Map::iter_wrap;
    let m1: L1Map<[u8; 20], Time> = black_box(L1Map::Small(VecDeque::new()));
    let m2: L1Map<(), Time> = black_box(L1Map::Small(VecDeque::new()));
    let _ = black_box(black_box(fp_iter_32)(&m1));
    let _ = black_box(black_box(fp_iter_12)(&m2));

    let th = black_box(Time { date: 0, secs: 0, frac: 0 });
    let mut f = |(), t: &Time| if *t <= th { ControlFlow::Continue(()) } else { ControlFlow::Break(()) };
    let mut c = m1.iter().map(|(_, v)| v).chain(m2.iter().map(|(_, v)| v));
    let _ = black_box(run_try_fold(&mut c, f));
    let mut it1 = m1.iter().map(|(_, v)| v);
    let _ = black_box(run_try_fold_ref(&mut it1, &mut f));
    let mut it2 = m2.iter().map(|(_, v)| v);
    let _ = black_box(run_try_fold(&mut it2, f));
}
