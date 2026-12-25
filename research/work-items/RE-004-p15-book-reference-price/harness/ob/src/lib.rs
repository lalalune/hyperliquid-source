//! Book reference price on node #115 (0x38d26a0 and 0x38d2790, 232 bytes each).
//!
//! price(): best price of each side (an out-of-line call that also gets the book),
//! the nonzero sides collected into a Vec<u64>, the +0x108 word (last) pushed
//! unconditionally, the median of that vector, and last when the median is 0.
//! Book, Sides, LevelA/LevelB, best and the field padding are stand-ins: the
//! target shows only offsets +0xa8 (sides) and +0x108 (last).
//! The bulk! functions are a build device only: they keep the sides and pricing
//! modules in separate codegen units so that best keeps its unused second
//! argument and stays a direct call, as in #115. They are not a claim about the node.
macro_rules! bulk {
    ($($n:ident),*) => { $( pub fn $n(v: &mut Vec<String>, n: usize) -> String { for i in 0..n { v.push(format!("{i}:{}:{}", i * 5, stringify!($n))); } v.sort_unstable(); v.dedup(); v.join(",") } )* pub fn bulk_all(v: &mut Vec<String>) -> usize { 0 $( + $n(v, 3).len() )* } };
}
use std::hint::black_box;
use std::num::NonZeroU64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side { Bid, Ask }

pub use sides::Sides;

#[repr(C)]
pub struct Book<L> {
    pub head: [u64; 21],
    pub sides: Sides<L>,
    pub mid: [u64; 4],
    pub last: u64,
}

fn median(xs: &[u64]) -> u64 {
    if xs.is_empty() { return 0; }
    let mut v = xs.to_vec();
    v.sort_unstable();
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { v[n / 2 - 1].midpoint(v[n / 2]) }
}

#[inline]
fn nonzero(pxs: [(Side, Option<NonZeroU64>); 2]) -> Vec<u64> {
    pxs.into_iter().filter_map(|(_, px)| px.map(NonZeroU64::get)).collect()
}

macro_rules! price {
    ($l:ty) => {
        impl Book<$l> {
            pub fn price(&self) -> u64 {
                let best = self.sides.best(self);
                let mut pxs = nonzero([(Side::Bid, best[0]), (Side::Ask, best[1])]);
                pxs.push(self.last);
                let m = median(&pxs);
                if m == 0 { self.last } else { m }
            }
        }
    };
}
mod sides {
    use super::*;
    pub struct Sides<L> { pub halves: [std::collections::BTreeMap<i64, L>; 2], pub extra: [u64; 2] }
    macro_rules! best {
        ($l:ty) => {
        impl Sides<$l> {
            #[inline(never)]
            pub(crate) fn best(&self, _book: &Book<$l>) -> [Option<NonZeroU64>; 2] {
                [self.halves[0].iter().next().and_then(|(k, _)| NonZeroU64::new(k.unsigned_abs())), self.halves[1].iter().next().and_then(|(k, _)| NonZeroU64::new(k.unsigned_abs()))]
            }
        }
        };
    }
    pub fn bulk_a(v: &[u64]) -> u64 { let mut h = 0u64; for (i, x) in v.iter().enumerate() { h = h.rotate_left(5) ^ x.wrapping_mul(i as u64 + 7); if h % 13 == 1 { h = h.wrapping_add(v.len() as u64); } } h }
    pub fn bulk_b(v: &mut Vec<String>, n: usize) { for i in 0..n { v.push(format!("{i}-{}", i * 3)); } v.sort(); v.dedup(); }
    pub fn bulk_c(m: &std::collections::BTreeMap<u64, String>) -> String { m.iter().map(|(k, v)| format!("{k}{v}")).collect::<Vec<_>>().join(",") }
    pub fn bulk_d(m: &mut std::collections::HashMap<String, Vec<u64>>, k: &str) { m.entry(k.to_string()).or_default().extend([1, 2, 3]); }
    bulk!(s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15,s16,s17,s18,s19,s20);
    best!(LevelA);
    best!(LevelB);
}

mod pricing {
    use super::*;
    pub fn bulk_e(v: &[u64]) -> u64 { let mut h = 1u64; for (i, x) in v.iter().enumerate() { h = h.rotate_right(3) ^ x.wrapping_mul(i as u64 + 11); if h % 17 == 2 { h = h.wrapping_sub(v.len() as u64); } } h }
    pub fn bulk_f(v: &mut Vec<String>, n: usize) { for i in 0..n { v.push(format!("{i}:{}", i * 5)); } v.sort_unstable(); v.dedup(); }
    pub fn bulk_g(m: &std::collections::BTreeMap<u32, String>) -> String { m.iter().map(|(k, v)| format!("{v}{k}")).collect::<Vec<_>>().join(";") }
    bulk!(p1,p2,p3,p4,p5,p6,p7,p8,p9,p10,p11,p12,p13,p14,p15,p16,p17,p18,p19,p20);
    price!(LevelA);
    price!(LevelB);
}

pub struct LevelA([u64; 16]);
pub struct LevelB([u32; 32]);

pub fn exercise(n: usize) {
    if n > 7 {
        let f: fn(&Book<LevelA>) -> u64 = |b| b.price();
        let g: fn(&Book<LevelB>) -> u64 = |b| b.price();
        black_box((f, g));
        black_box((pricing::bulk_all as fn(&mut Vec<String>) -> usize, sides::bulk_all as fn(&mut Vec<String>) -> usize));
        black_box((pricing::bulk_e as fn(&[u64]) -> u64, pricing::bulk_f as fn(&mut Vec<String>, usize), pricing::bulk_g as fn(&std::collections::BTreeMap<u32, String>) -> String, sides::bulk_a as fn(&[u64]) -> u64, sides::bulk_b as fn(&mut Vec<String>, usize), sides::bulk_c as fn(&std::collections::BTreeMap<u64, String>) -> String, sides::bulk_d as fn(&mut std::collections::HashMap<String, Vec<u64>>, &str)));
    }
}
