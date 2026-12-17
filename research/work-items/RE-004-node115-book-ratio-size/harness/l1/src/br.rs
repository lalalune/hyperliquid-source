//! RE-004 clean-room model of node 115 FDE 0x38b7060 (book ratio scaled size).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub struct Val {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: u64,
    pub e: u64,
    pub f: u64,
}

pub enum Book {
    Small(VecDeque<(u64, Val)>),
    Large(BTreeMap<u64, Val>),
}

impl Book {
    pub fn get(&self, k: &u64) -> Option<&Val> {
        match self {
            Book::Small(d) => {
                let i = d.binary_search_by(|(x, _)| x.cmp(k)).ok()?;
                d.get(i).map(|(_, v)| v)
            }
            Book::Large(m) => m.get(k),
        }
    }
}

pub struct Asset {
    pub a: [u64; 4],
}

#[repr(C)]
pub struct Meta {
    pub universe: Vec<Asset>,
    pub pad: [u64; 7],
    pub dex: u64,
}

impl Meta {
    pub fn asset(&self, asset: u64) -> Option<&Asset> {
        if asset / 10000 == self.dex {
            self.universe.get((asset % 10000) as usize)
        } else {
            None
        }
    }
}

fn fin(x: f64) -> Option<f64> {
    if x.is_finite() { Some(x) } else { None }
}

fn ratio(v: &Val) -> Option<f64> {
    if (v.d as f64) < v.c {
        return None;
    }
    let a = fin(v.a)?;
    let b = fin(v.b)?;
    if b.abs() < 1e-15 {
        return None;
    }
    fin(a / b)
}

#[inline(never)]
pub fn scaled(book: &Book, asset: u64, n: u64, meta: &Meta) -> u64 {
    let r = book.get(&asset).and_then(ratio).unwrap_or(0.0);
    meta.asset(asset).unwrap();
    let x = ((1.0 + r.clamp(-1.0, 1.0)) * n as f64).round().max(0.0);
    let x = if x.is_finite() { if x > u64::MAX as f64 { u64::MAX as f64 } else { x } } else { 0.0 };
    (x as u64).max(1)
}

pub fn anchor_br(b: &Book, m: &Meta) {
    black_box(scaled(black_box(b), black_box(7), black_box(3), black_box(m)));
}
