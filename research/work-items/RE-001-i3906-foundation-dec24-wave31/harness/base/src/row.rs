//! The stored row, the update, and how one is applied to the other. Field names are placeholders. MIT.
use crate::l1_map::L1Map;
use std::{marker::PhantomData, num::NonZeroU64};

/// Three-state change of a value that may be absent.
#[derive(Clone, Copy)]
pub enum Set {
    Keep,
    Clear,
    Set(u64),
}

/// 12 bytes, aligned to 4, copied as one unit (the shape of chrono's `NaiveDateTime`).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct At {
    pub ymdf: i32,
    pub secs: u32,
    pub frac: u32,
}

#[derive(Clone)]
#[repr(C)]
pub struct Bucket {
    pub used: u64,
    pub rate: u64,
    pub cap: u64,
    pub unit: u64,
}

impl Bucket {
    /// `no_mangle` is a build device: it stops rustc from copying this small function into the caller's unit, as if it
    /// stood in another crate unit. The node inlines it only at link time (see the README).
    #[no_mangle]
    pub fn new(rate: u64, cap: u64) -> Self {
        Self { used: 0, rate, cap, unit: 100_000_000_000_000 }
    }
}

/// An amount with a marker type.
#[derive(Clone)]
pub struct Amount<T>(pub u64, pub PhantomData<T>);

impl<T> Amount<T> {
    #[inline]
    pub fn new(x: u64) -> Self {
        Amount(x, PhantomData)
    }
}

#[derive(Clone)]
pub struct Usage {
    pub n0: Amount<Row>,
    pub n1: Amount<Row>,
    pub n2: Amount<Row>,
    pub b: Amount<Row>,
}

/// Not `repr(C)`: rustc moves `a` and `seq` to the front because they have niches, and `at` to the end.
#[derive(Clone)]
pub struct Row {
    pub at: At,
    pub u: Usage,
    pub c: u64,
    pub l: [Bucket; 2],
    pub w: [u64; 4],
    pub seq: NonZeroU64,
    pub a: Option<u64>,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Opts {
    pub w: Option<[u64; 4]>,
    pub rate1: Option<u64>,
    pub rate2: Option<u64>,
    pub cap1: Option<u64>,
    pub cap2: Option<u64>,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Update {
    pub o: Opts,
    pub a: Set,
    pub b: Set,
    pub c: Set,
    pub seq: NonZeroU64,
    pub at: At,
}

#[repr(C)]
pub struct Ctx {
    pub x: [u64; 93],
    pub m: L1Map<u64, u64>,
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Error { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16 }

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Row>() == 0xb0 && size_of::<Update>() == 0xb0);
    assert!(offset_of!(Row, a) == 0 && offset_of!(Row, seq) == 0x10 && offset_of!(Row, u) == 0x18);
    assert!(offset_of!(Row, c) == 0x38 && offset_of!(Row, l) == 0x40 && offset_of!(Row, w) == 0x80);
    assert!(offset_of!(Row, at) == 0xa0);
};

/// Stand-in for node #115 0x369f950, which is not rebuilt here. Only its signature is taken from the node.
#[inline(never)]
pub fn problems(key: u64, row: &Row, ctx: &Ctx) -> Vec<String> {
    let mut v = Vec::new();
    if ctx.m.get(&key).is_some() {
        v.push(row.u.b.0.to_string())
    }
    if row.l[0].rate > ctx.x[3] {
        v.push(format!("{} {}", row.l[1].cap, key))
    }
    v
}

/// Replace a value when a new one is given. Generic conversions keep this out of rustc's own (MIR) inliner.
#[inline]
fn replace<T, V: Clone + Into<U>, U: Clone + Into<T>>(to: &mut T, v: &Option<V>) {
    if let Some(v) = v {
        let u: U = v.clone().into();
        *to = u.clone().into()
    }
}

#[inline]
pub fn apply(row: &mut Row, o: &Opts, a: Set, b: Set, c: Set) {
    if let Some(w) = o.w {
        row.w = w
    }
    match a {
        Set::Keep => {}
        Set::Clear => row.a = None,
        Set::Set(v) => row.a = Some(v),
    }
    replace::<_, _, u64>(&mut row.l[0].rate, &o.rate1);
    replace::<_, _, u64>(&mut row.l[1].rate, &o.rate2);
    replace::<_, _, u64>(&mut row.l[0].cap, &o.cap1);
    replace::<_, _, u64>(&mut row.l[1].cap, &o.cap2);
    match b {
        Set::Keep => {}
        Set::Clear => row.u.b.0 = 0,
        Set::Set(v) => row.u.b.0 = v,
    }
    match c {
        Set::Keep => {}
        Set::Clear => row.c = 0,
        Set::Set(v) => row.c = v,
    }
}

/// A new row needs every field. At least one of `a` and `b` must be `Clear`.
#[inline]
pub fn create(o: &Opts, a: Set, b: Set, c: Set, seq: NonZeroU64, at: &At) -> Option<Row> {
    let (a, b) = match (a, b) {
        (Set::Set(a), Set::Clear) => (Some(a), 0),
        (Set::Clear, Set::Clear) => (None, 0),
        (Set::Clear, Set::Set(b)) => (None, b),
        _ => return None,
    };
    let c = match c {
        Set::Keep => return None,
        Set::Clear => 0,
        Set::Set(v) => v,
    };
    let (rate1, cap1, rate2, cap2) = (o.rate1?, o.cap1?, o.rate2?, o.cap2?);
    let l = [Bucket::new(rate1, cap1), Bucket::new(rate2, cap2)];
    let u = Usage { n0: Amount::new(0), n1: Amount::new(0), n2: Amount::new(0), b: Amount::new(b) };
    Some(Row { a, seq, u, c, l, w: o.w?, at: *at })
}
