#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Wave-21 hb_mid harness program X: a broader `IndexMap` operation matrix over the value layouts
//! found for the hb_mid lane (kept apart from the main program so that adding instantiations
//! cannot change inlining of the main program's matched bodies). Harness types only fix a layout
//! (size, alignment, niche position, drop behaviour); they make no claim about the node's types.

use core::hint::black_box;
use std::collections::BTreeMap;
use std::hash::Hash;

use indexmap::IndexMap;

/// 20-byte key without niche, alignment 1.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct A20(pub [u8; 20]);

/// 200-byte POD enum: tag (niche) at offset 0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum V200E {
    A([u64; 24]),
    B([u64; 24]),
}
impl Default for V200E {
    fn default() -> Self {
        V200E::A([0; 24])
    }
}

/// 56-byte POD enum: tag (niche) at offset 0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum V56E {
    A([u64; 6]),
    B([u64; 6]),
}
impl Default for V56E {
    fn default() -> Self {
        V56E::A([0; 6])
    }
}

/// 32-byte value: owned buffer of 8-byte elements plus a word.
#[derive(Clone, PartialEq, Eq, Hash, Default, Debug)]
pub struct V32D {
    pub v: Vec<u64>,
    pub x: u64,
}

/// 224-byte value with several owned fields (out-of-line drop glue).
#[derive(Clone, Debug)]
pub struct V224X {
    pub a: [u64; 19],
    pub s: Vec<String>,
    pub t: String,
    pub m: BTreeMap<u64, [u64; 3]>,
}
impl Default for V224X {
    fn default() -> Self {
        Self { a: [0; 19], s: Vec::new(), t: String::new(), m: Default::default() }
    }
}

#[inline(never)]
fn ops<K, V>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default + Clone,
{
    let mut m: IndexMap<K, V> = IndexMap::with_capacity(n);
    black_box(&mut m);
    m.insert(K::default(), V::default());
    black_box(&mut m);
    black_box(m.get(&K::default()).is_some());
    black_box(m.get_index_of(&K::default()));
    black_box(m.get_full(&K::default()).is_some());
    black_box(m.get_mut(&K::default()).is_some());
    black_box(m.contains_key(&K::default()));
    black_box(m.swap_remove(&K::default()).is_some());
    black_box(&mut m);
    black_box(m.shift_remove(&K::default()).is_some());
    black_box(&mut m);
    m.retain(|_, _| black_box(true));
    m.reserve(n);
    let c = m.clone();
    black_box(&c);
    let mut d: IndexMap<K, V> = IndexMap::new();
    d.extend(c);
    black_box(&mut d);
    black_box(d.pop().is_some());
    drop(black_box(d));
    drop(black_box(m));
}

#[inline(never)]
pub fn run_all(x: &[u8]) -> usize {
    let n = x.len();
    ops::<A20, V200E>(n);
    ops::<u64, V56E>(n);
    ops::<A20, V32D>(n);
    ops::<A20, BTreeMap<u64, [u64; 3]>>(n);
    ops::<A20, V224X>(n);
    ops::<A20, Vec<u8>>(n);
    n
}
