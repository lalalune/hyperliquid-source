// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node 115 FDE 0x37c1480..0x37c16e8 (616 B): the out-of-line
//! <Map<Range<usize>, F> as Iterator>::try_fold that sums per-asset notional
//! px * szi over asset ids base * 10000 + i, returning None on any overflow.
//!
//! Observed in the target: arguments (rdi = &mut Map {f: &St @0, start @8, end @0x10},
//! rsi = initial i64, rdx = pointer to a two-word closure {&Cache, &St}); id = base(+0x50) *
//! 10000 + i with checked mul/add panics; price = Cache.px when nonzero and Cache.id == id,
//! else rows(Vec of 96 B at +0x148)[id % 10000].px(+0x20) with the bounds panic at
//! l1/src/clearinghouse/oracle/oracle.rs:433; size from an L1Map at +0xf0 (VecDeque of
//! 16 B entries searched by the out-of-line binary_search_by 0x45547e0, else an inline
//! BTreeMap search); missing size adds 0; i64::try_from(px), checked_mul, checked_add.
//! Inferred, not observed: every name, the field meanings and the closure capture shape.
//!
//! Harness only: Iterator::try_fold is called through black_box(fn pointer) so that the
//! instance stays out of line, as the caller 0x4487492 calls it in the target. The other
//! L1Map::get callers keep binary_search_by out of line, as its 86 callers do in the target.
pub use fold_l1map::L1Map;
use std::hint::black_box;
use std::num::NonZeroU64;

pub struct Row {
    pub w: [u64; 4],
    pub px: u64,
    pub z: [u64; 7],
}

pub struct Cache {
    pub px: Option<NonZeroU64>,
    pub id: u64,
    pub other: u64,
}

#[repr(C)]
pub struct St {
    pub a: [u64; 2],
    pub n: usize,
    pub b: [u64; 7],
    pub base: u64,
    pub c: [u64; 19],
    pub positions: L1Map<u64, i64>,
    pub d: [u64; 7],
    pub rows: Vec<Row>,
}

pub mod risk {
    use super::*;
    #[inline(always)]
    fn run_try_fold_v<I, F>(it: &mut I, init: i64, f: F) -> Option<i64>
    where
        I: Iterator,
        F: FnMut(i64, I::Item) -> Option<i64>,
    {
        let fp: fn(&mut I, i64, F) -> Option<i64> = Iterator::try_fold;
        black_box(fp)(it, init, f)
    }

    pub struct Ctx<'a> {
        pub cache: &'a Cache,
        pub st: &'a St,
    }

    #[inline(always)]
    pub fn total(st: &St, cache: &Cache, init: i64) -> Option<i64> {
        let ctx = Ctx { cache, st };
        let ctx = &ctx;
        let g = move |acc: i64, id: u64| {
            let cache = ctx.cache;
            let st = ctx.st;
            let px = match cache.px {
                Some(p) if id == cache.id => p.get(),
                _ => st.rows[(id % 10000) as usize].px,
            };
            let term = match st.positions.get(&id) {
                Some(sz) => i64::try_from(px).ok()?.checked_mul(*sz)?,
                None => 0,
            };
            acc.checked_add(term)
        };
        let mut it = (0..st.n).map(|i| st.base * 10000 + i as u64);
        run_try_fold_v(&mut it, init, g)
    }
}
pub use risk::total;

pub mod other {
    use super::*;
    #[inline(never)]
    pub fn sz_of(st: &St, id: u64) -> i64 {
        st.positions.get(&id).copied().unwrap_or(0)
    }

    #[inline(never)]
    pub fn has(st: &St, id: u64) -> bool {
        st.positions.get(&id).is_some()
    }

    #[inline(never)]
    pub fn sz2(st: &St, a: u64, b: u64) -> Option<i64> {
        Some(*st.positions.get(&a)? + *st.positions.get(&b)?)
    }
}
pub use other::*;

fn make_st() -> St {
    St {
        a: [0; 2],
        n: 3,
        b: [0; 7],
        base: 1,
        c: [0; 19],
        positions: L1Map::default(),
        d: [0; 7],
        rows: Vec::new(),
    }
}

#[inline(never)]
pub fn margin_a(st: &St, cache: &Cache, init: i64) -> Option<i64> {
    total(st, cache, init)
}

#[inline(never)]
pub fn margin_b(st: &St) -> Option<i64> {
    let cache = Cache {
        px: None,
        id: 0,
        other: 0,
    };
    total(st, &cache, 0)
}

#[inline(never)]
pub fn anchor() {
    let st: St = black_box(make_st());
    let c = Cache {
        px: NonZeroU64::new(black_box(3)),
        id: black_box(4),
        other: 0,
    };
    black_box(margin_a(black_box(&st), black_box(&c), black_box(7)));
    black_box(margin_b(black_box(&st)));
    black_box(sz_of(&st, black_box(1)));
    black_box(has(&st, black_box(1)));
    black_box(sz2(&st, black_box(1), 2));
}
