//! Book refresh of one DEX that leaves out the assets of a set (#115 0x5aeb8e0, 0x5aebac0).
//! Adapted from src/node115-dex-registry-book-refresh (#115 0x274f9d0), which has no set.
//! Types, callee bodies and names are stand-ins; offsets and call boundaries are fitted.
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

pub(crate) enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K, V> L1Map<K, V> {
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }
    fn iter(&self) -> Box<dyn Iterator<Item = (&K, &V)> + '_> {
        match self {
            Self::Small(d) => Box::new(d.iter().map(|(k, v)| (k, v))),
            Self::Large(b) => Box::new(b.iter()),
        }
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
    #[inline]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self::from_vec(iter.into_iter().collect())
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    fn from_vec(mut vec: Vec<(K, V)>) -> Self {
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
    pub x4c8: BTreeSet<u64>,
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
        self.w[2] = args.marks.iter().count() as u64;
        self.w[3] = args.marks.iter().fold(0u64, |a, (k, _)| a.wrapping_mul(100).wrapping_add(k % 10000));
        self.w[4] = args.marks.iter().next().map_or(0, |(_, m)| m.0[2].to_bits());
        black_box(&args);
    }
}
pub(crate) struct Mark(pub [f64; 3]);
impl Dex {
    #[inline(never)]
    pub fn limit(&self, k: u64) -> f64 {
        black_box(k as f64)
    }
    #[inline]
    fn mark(&self, k: u64, factor: &f64) -> Mark {
        let limit = self.limit(k);
        let size = self.assets[(k % 10000) as usize];
        let px = self.px_of(k);
        Mark([size as f64, px as f64, limit * *factor])
    }
}
impl State {
    #[inline(never)]
    pub fn refresh(&mut self, mode: u8, time: &Time, a: &u64, b: usize, c: usize, d: usize) {
        let prices = self.dex.prices();
        let factor = if mode == 2 { 1.5 } else { 1.0 };
        let marks = match &self.m378 {
            L1Map::Large(_) => {
                let dex = &self.dex;
                let range = 0..dex.assets.len();
                let skip = &self.x4c8;
                range
                    .map(|i| dex.asset_key(i))
                    .filter(|k| !skip.contains(k))
                    .map(|k| (k, dex.mark(k, &factor)))
                    .collect()
            }
            L1Map::Small(_) => L1Map::new(),
        };
        self.book.update(Args { prices, marks, a, m: &self.m378, dex: &self.dex, b, c, d, time: *time, mode });
    }
}
#[unsafe(no_mangle)]
pub fn exercise_all(b: &[u8]) {
    let n = b.len();
    let dex = Dex { assets: vec![1; n], _p0: [0; 7], id: n as u64, _p1: [0; 19], px: L1Map::new(), _p2: [0; 7] };
    let mut s = Box::new(State { dex, book: Book { w: [0; 70] }, m378: L1Map::new(), _p3: [0; 38], x4c8: BTreeSet::new() });
    let t = Time { date: n as i32, secs: 1, frac: 2 };
    s.refresh(b[0], &t, &(n as u64), n + 1, n + 2, n + 3);
    black_box(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mode: u8, large: bool, n: usize, skip: &[u64]) -> [u64; 5] {
        let dex = Dex { assets: vec![1; n], _p0: [0; 7], id: 2, _p1: [0; 19], px: L1Map::new(), _p2: [0; 7] };
        let m378 = if large { L1Map::Large(BTreeMap::new()) } else { L1Map::new() };
        let x4c8 = skip.iter().copied().collect();
        let mut s = State { dex, book: Book { w: [0; 70] }, m378, _p3: [0; 38], x4c8 };
        s.refresh(mode, &Time { date: 0, secs: 0, frac: 0 }, &7, 0, 0, 0);
        std::array::from_fn(|i| s.book.w[i])
    }

    #[test]
    fn assets_of_the_set_are_left_out() {
        assert_eq!(run(0, true, 4, &[])[2..4], [4, 10203]);
        assert_eq!(run(0, true, 4, &[20_001, 20_003, 1])[2..4], [2, 2]);
        assert_eq!(run(0, true, 2, &[20_000, 20_001])[2..4], [0, 0]);
        assert_eq!(run(0, true, 0, &[])[2..4], [0, 0]);
        assert_eq!(run(0, true, 70, &[20_000])[2], 69);
    }

    #[test]
    fn the_map_is_empty_without_a_tree() {
        assert_eq!(run(0, false, 4, &[]), [0; 5]);
    }

    #[test]
    fn mode_two_uses_one_and_a_half() {
        for (mode, factor) in [(0, 1.0), (1, 1.0), (2, 1.5), (3, 1.0)] {
            assert_eq!(f64::from_bits(run(mode, true, 1, &[])[4]), 20_000.0 * factor);
        }
    }
}
