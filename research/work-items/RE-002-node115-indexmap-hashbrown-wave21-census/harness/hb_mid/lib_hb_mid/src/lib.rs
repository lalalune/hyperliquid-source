#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Wave-21 hb_mid harness: independently authored callers of unmodified indexmap 2.7.1 /
//! hashbrown 0.15.2 code. Harness types only choose a layout (size, alignment, niche, drop);
//! they make no claim about the node's real types.

use core::hint::black_box;
use std::hash::Hash;

use indexmap::IndexMap;

/// 20-byte key without niche, alignment 1.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct A20(pub [u8; 20]);

/// 200-byte POD value with a `bool` niche.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct V200N {
    pub a: [u64; 24],
    pub b: bool,
}
impl Default for V200N {
    fn default() -> Self {
        Self { a: [0; 24], b: false }
    }
}

/// 56-byte POD value with a `bool` niche.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct V56N {
    pub a: [u64; 6],
    pub b: bool,
}

/// 32-byte value: owned buffer of 8-byte elements plus a word.
#[derive(Clone, PartialEq, Eq, Hash, Default, Debug)]
pub struct V32D {
    pub v: Vec<u64>,
    pub x: u64,
}

/// 24-byte value without niche, with an out-of-line `Drop`.
#[derive(Clone, PartialEq, Eq, Hash, Default, Debug)]
pub struct V24D {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}
impl Drop for V24D {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.a);
    }
}

/// 224-byte value without niche, with an out-of-line `Drop`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct V224D {
    pub a: [u64; 28],
}
impl Default for V224D {
    fn default() -> Self {
        Self { a: [0; 28] }
    }
}
impl Drop for V224D {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.a[0]);
    }
}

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

/// 24-byte value without niche whose drop glue owns strings.
#[derive(Default, Debug)]
pub struct V24U {
    pub c: core::cell::UnsafeCell<Vec<String>>,
}
/// 24-byte value without niche owning a byte buffer.
#[derive(Default, Debug)]
pub struct V24B {
    pub c: core::cell::UnsafeCell<Vec<u8>>,
}

/// 224-byte values with owned tails.
#[derive(Debug)]
pub struct V224S {
    pub a: [u64; 25],
    pub s: Vec<String>,
}
impl Default for V224S {
    fn default() -> Self {
        Self { a: [0; 25], s: Vec::new() }
    }
}
#[derive(Debug)]
pub struct V224T {
    pub a: [u64; 25],
    pub s: String,
}
impl Default for V224T {
    fn default() -> Self {
        Self { a: [0; 25], s: String::new() }
    }
}

/// 24-byte value without niche: an opaque boxed callback (whose drop may unwind) and a word.
pub struct V24F {
    pub f: core::cell::UnsafeCell<Box<dyn Fn() -> u64>>,
    pub x: u64,
}
impl Default for V24F {
    fn default() -> Self {
        Self { f: core::cell::UnsafeCell::new(Box::new(|| 7)), x: 0 }
    }
}

/// 224-byte value: POD words plus an opaque boxed callback.
pub struct V224F {
    pub a: [u64; 26],
    pub f: core::cell::UnsafeCell<Box<dyn Fn() -> u64>>,
}
impl Default for V224F {
    fn default() -> Self {
        Self { a: [0; 26], f: core::cell::UnsafeCell::new(Box::new(|| 9)) }
    }
}

/// 224-byte value: POD words plus an ordered map (24 bytes, no niche).
#[derive(Clone, Debug)]
pub struct V224M {
    pub a: [u64; 25],
    pub m: std::collections::BTreeMap<u64, [u64; 3]>,
}
impl Default for V224M {
    fn default() -> Self {
        Self { a: [0; 25], m: Default::default() }
    }
}

/// 224-byte value with several owned fields (out-of-line drop glue).
#[derive(Clone, Debug)]
pub struct V224X {
    pub a: [u64; 19],
    pub s: Vec<String>,
    pub t: String,
    pub m: std::collections::BTreeMap<u64, [u64; 3]>,
}
impl Default for V224X {
    fn default() -> Self {
        Self { a: [0; 19], s: Vec::new(), t: String::new(), m: Default::default() }
    }
}

#[inline(never)]
fn ex_entry<K, V>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default,
{
    let mut m: IndexMap<K, V> = IndexMap::with_capacity(n);
    black_box(&mut m);
    black_box(m.entry(K::default()).or_insert(V::default()) as *mut V);
    black_box(&mut m);
    let (i, _) = m.insert_full(K::default(), V::default());
    black_box(i);
    drop(black_box(m));
}

#[inline(never)]
fn ex_entry2<K, V>(m: &mut IndexMap<K, V>, k: K, v: V)
where
    K: Hash + Eq,
{
    black_box(m.entry(k).or_insert(v) as *mut V);
}

#[inline(never)]
fn ex_clone<K, V>(m: &IndexMap<K, V>) -> IndexMap<K, V>
where
    K: Clone,
    V: Clone,
{
    m.clone()
}

#[inline(never)]
fn ex_clone2<K, V>(m: &IndexMap<K, V>, n: usize)
where
    K: Clone,
    V: Clone,
{
    let c = m.clone();
    black_box(&c);
    if n > 3 {
        let d = c.clone();
        black_box(&d);
    }
}

#[inline(never)]
fn ex_all<K, V>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default,
{
    ex_entry::<K, V>(n);
    let mut m: IndexMap<K, V> = IndexMap::new();
    ex_entry2(&mut m, K::default(), V::default());
    black_box(&mut m);
}

#[inline(never)]
fn ex_all_clone<K, V>(n: usize)
where
    K: Hash + Eq + Default + Clone,
    V: Default + Clone,
{
    ex_all::<K, V>(n);
    let mut m: IndexMap<K, V> = IndexMap::new();
    m.insert(K::default(), V::default());
    black_box(&mut m);
    let c = ex_clone(&m);
    ex_clone2(&c, n);
    black_box(&c);
}

#[inline(never)]
pub fn run_all(x: &[u8]) -> usize {
    let n = x.len();
    ex_all::<A20, V200E>(n);
    ex_all::<u64, V56E>(n);
    ex_all::<A20, V32D>(n);
    ex_all::<A20, V24U>(n);
    ex_all::<A20, V24B>(n);
    ex_all::<A20, V224S>(n);
    ex_all::<A20, V224T>(n);
    ex_all::<A20, V24F>(n);
    ex_all::<A20, std::collections::BTreeMap<u64, [u64; 3]>>(n);
    ex_all::<A20, V224M>(n);
    ex_all::<A20, V224X>(n);
    ex_all::<A20, V224F>(n);
    ex_all_clone::<A20, Vec<u8>>(n);
    ex_all_clone::<A20, String>(n);
    n
}
