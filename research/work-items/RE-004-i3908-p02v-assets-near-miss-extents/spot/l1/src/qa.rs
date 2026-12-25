//! RE-004 clean-room model of node 115 FDEs 0x22f0280 and 0x5afb3b0 (490-byte twins).
//! Names are inferred; only offsets, control flow and call targets are observed.
use std::hint::black_box;
use std::num::NonZeroU64;

pub use crate::qtys::{Sa, Sb};

/// Triple at item offset 0x258: key, first quantity, second quantity.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Q {
    pub id: u64,
    pub a: Sa,
    pub b: Sb,
}

/// 0x288-byte element; only the triple at +0x258 is read.
#[repr(C)]
pub struct Item {
    pub pad: [u64; 73],
    pub q: Q,
    pub pad2: [u64; 3],
}

/// Written as [per, a, b, id]; per is the NonZero niche (0 means None).
pub struct R {
    pub per: NonZeroU64,
    pub a: Sa,
    pub b: Sb,
    pub id: u64,
}

/// Sum the triples of all items (alerting adds), requiring every key to equal the
/// first key; None when empty, on a key mismatch, when a > b or when a == 0.
#[inline(never)]
pub fn aggregate(items: &[Item]) -> Option<R> {
    let (first, rest) = items.split_first()?;
    let mut q = first.q;
    if rest
        .iter()
        .position(|it| {
            let Q { id, a, b } = it.q;
            q.a = q.a + a;
            q.b = q.b + b;
            id != q.id
        })
        .is_some()
    {
        return None;
    }
    if q.a.0 > q.b.0 || q.a.0.wrapping_sub(1) >= q.b.0 {
        return None;
    }
    let per = NonZeroU64::new(q.b.0 / q.a.0)?;
    Some(R { per, a: q.a, b: q.b, id: q.id })
}

pub fn anchor_qa(v: &[Item]) {
    black_box(aggregate(black_box(v)));
}

#[inline]
pub fn aggregate_inl(items: &[Item]) -> Option<R> {
    let (first, rest) = items.split_first()?;
    let mut q = first.q;
    if rest
        .iter()
        .position(|it| {
            let Q { id, a, b } = it.q;
            q.a = q.a + a;
            q.b = q.b + b;
            id != q.id
        })
        .is_some()
    {
        return None;
    }
    if q.a.0 > q.b.0 || q.a.0.wrapping_sub(1) >= q.b.0 {
        return None;
    }
    let per = NonZeroU64::new(q.b.0 / q.a.0)?;
    Some(R { per, a: q.a, b: q.b, id: q.id })
}


pub trait Row { fn q(&self) -> Q; }
impl Row for Item { #[inline] fn q(&self) -> Q { self.q } }
#[repr(C)]
pub struct SpotItem {
    pub pad: [u64; 75],
    pub q: Q,
    pub pad2: [u64; 3],
}
impl Row for SpotItem { #[inline] fn q(&self) -> Q { self.q } }
#[inline]
pub fn aggregate_gen<T: Row>(items: &[T]) -> Option<R> {
    let (first, rest) = items.split_first()?;
    let mut q = first.q();
    if rest
        .iter()
        .position(|it| {
            let Q { id, a, b } = it.q();
            q.a = q.a + a;
            q.b = q.b + b;
            id != q.id
        })
        .is_some()
    {
        return None;
    }
    if q.a.0 > q.b.0 || q.a.0.wrapping_sub(1) >= q.b.0 {
        return None;
    }
    let per = NonZeroU64::new(q.b.0 / q.a.0)?;
    Some(R { per, a: q.a, b: q.b, id: q.id })
}
