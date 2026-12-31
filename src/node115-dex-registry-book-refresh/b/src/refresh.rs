// SPDX-License-Identifier: MIT
//! Node #115 0x274f9d0 (450 B, dex-registry; only caller 0x2bf2ed0).
//!
//! Observed in #115: the function takes (&mut state, mode: u8, time: &12-byte value,
//! four word arguments), collects a Vec of 8-byte values over 0..state.len (+0x10) through
//! the out-of-line Vec::from_iter 0x3d6f260 (per index: id at +0x50 * 10000 + i, checked,
//! then a lookup in the map at +0xf0), picks 1.0 or 1.5 by mode == 2, builds an
//! L1Map<u64, 24-byte value> through L1Map::from_iter 0x2cfc8c0 only when the map at
//! +0x378 is the BTreeMap variant (else an empty VecDeque map), and passes a 120-byte
//! argument struct by value to 0x2d193f0 with &mut state+0x148.
//!
//! Everything here is a layout stand-in: the padding arrays, the value types, the
//! callee bodies (Book::update, the closures, mark) and all names are ours. Only the
//! offsets, the closure capture order, the argument struct layout and field order and the
//! inlining boundaries were fitted to #115. The window is this wrapper alone.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub(crate) enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> L1Map<K, V> {
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            Self::Small(d) => d.binary_search_by(|(a, _)| a.cmp(k)).ok().map(|i| &d[i].1),
            Self::Large(b) => b.get(k),
        }
    }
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

#[derive(Clone, Copy)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

#[repr(C)]
pub struct Dex {
    pub assets: Vec<u64>,
    pub _p0: [u64; 7],
    pub id: u64,
    pub _p1: [u64; 19],
    pub px: L1Map<u64, u64>,
    pub _p2: [u64; 7],
}
impl Dex {
    #[inline]
    pub fn asset_key(&self, i: usize) -> u64 {
        self.id * 10000 + i as u64
    }
    pub fn prices(&self) -> Vec<u64> {
        (0..self.assets.len()).map(|i| self.asset_key(i)).map(|k| self.px_of(k)).collect()
    }
    pub fn px_of(&self, k: u64) -> u64 {
        self.px.get(&k).copied().unwrap_or(0)
    }
}
pub struct Book {
    pub w: [u64; 70],
}
#[repr(C)]
pub struct State {
    pub dex: Dex,
    pub book: Book,
    pub m378: L1Map<u64, u64>,
    pub _p3: [u64; 38],
    pub x4c8: L1Map<u64, u64>,
}
pub struct Args<'a> {
    pub prices: Vec<u64>,
    pub mode: u8,
    pub time: Time,
    pub a: &'a u64,
    pub m: &'a L1Map<u64, u64>,
    pub dex: &'a Dex,
    pub b: usize,
    pub marks: L1Map<u64, Mark>,
    pub c: usize,
    pub d: usize,
}
impl Book {
    #[inline(never)]
    pub(crate) fn update(&mut self, args: Args) {
        if let L1Map::Large(_) = args.m {
            self.w[1] = *args.a;
        }
        self.w[0] = args.prices.iter().sum::<u64>() + args.time.secs as u64 + args.mode as u64;
        black_box(&args);
    }
}
pub(crate) struct Mark(pub [f64; 3]);
fn mark(x: &L1Map<u64, u64>, dex: &Dex, k: u64, factor: f64) -> Mark {
    let p = x.get(&k).copied().unwrap_or(0) as f64;
    Mark([p, p * factor, dex.id as f64 / factor])
}
impl State {
    #[inline(never)]
    pub fn refresh(&mut self, mode: u8, time: &Time, a: &u64, b: usize, c: usize, d: usize) {
        let prices = self.dex.prices();
        let factor = if mode == 2 { 1.5 } else { 1.0 };
        let marks = match &self.m378 {
            L1Map::Large(_) => {
                let range = 0..self.dex.assets.len();
                let x4c8 = &self.x4c8;
                range
                .map(|i| self.dex.asset_key(i))
                .map(|k| (k, mark(x4c8, &self.dex, k, factor)))
                .collect()
            }
            L1Map::Small(_) => L1Map::new(),
        };
        self.book.update(Args { prices, marks, a, m: &self.m378, dex: &self.dex, b, c, d, time: *time, mode });
    }
}
pub fn exercise_all(b: &[u8]) {
    let n = b.len();
    let dex = Dex { assets: vec![1; n], _p0: [0; 7], id: n as u64, _p1: [0; 19], px: L1Map::new(), _p2: [0; 7] };
    let mut s = Box::new(State { dex, book: Book { w: [0; 70] }, m378: L1Map::new(), _p3: [0; 38], x4c8: L1Map::new() });
    let t = Time { date: n as i32, secs: 1, frac: 2 };
    s.refresh(b.first().copied().unwrap_or(0), &t, &(n as u64), n + 1, n + 2, n + 3);
    black_box(s);
}

#[cfg(test)]
mod tests {
    #[test]
    fn exercise_all_accepts_an_empty_input() {
        super::exercise_all(&[]);
    }
}
