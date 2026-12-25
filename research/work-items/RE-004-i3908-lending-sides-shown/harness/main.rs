//! Rebuild of node #115 0x2f0f090: both sides of a lending position of one token as decimal amounts. MIT.
#![allow(dead_code)]
use base::Meta;
use map::L1Map;
use std::hint::black_box;
mod map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

/// Row of 0xb0 bytes with one index per side.
#[repr(C)]
pub struct Row {
    a: [u64; 11],
    first: u64,
    b: [u64; 3],
    second: u64,
    c: [u64; 6],
}
#[repr(C)]
pub struct Lending {
    pad: [u64; 11],
    rows: L1Map<Row>,
}
/// Per side a basis amount and a scaled amount.
#[repr(C)]
pub struct Position {
    first: (u64, u64),
    second: (u64, u64),
}
/// Per side the basis and the current value.
#[repr(C)]
pub struct Shown {
    first: Option<(f64, f64)>,
    second: Option<(f64, f64)>,
}

/// Powers of ten by repeated multiplication, as in the node's table 0x7cab68.
static POWERS: [f64; 256] = {
    let mut t = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
};

#[inline(never)]
pub fn shown(token: usize, position: &Position, lending: &Lending, meta: &Meta) -> Shown {
    Shown {
        first: side(meta, token, current(position.first, &lending.rows, token, |r| r.first)),
        second: side(meta, token, current(position.second, &lending.rows, token, |r| r.second)),
    }
}

#[inline]
fn current((basis, scaled): (u64, u64), rows: &L1Map<Row>, token: usize, index: impl Fn(&Row) -> u64) -> (u64, Option<u64>) {
    (basis, rows.get(&token).and_then(|row| scale::down(scaled as u128 * index(row) as u128)))
}

#[inline]
fn side(meta: &Meta, token: usize, (basis, value): (u64, Option<u64>)) -> Option<(f64, f64)> {
    value.map(|value| (decimal(meta, token, basis), decimal(meta, token, value)))
}

#[inline]
fn decimal(meta: &Meta, token: usize, v: u64) -> f64 {
    let unit = POWERS[spot_meta::token(meta, token).decimals as usize];
    v as f64 / unit
}

/// In a module of its own, this is compiled in another codegen unit and inlined at link time.
mod scale {
    pub fn down(n: u128) -> Option<u64> {
        u64::try_from(n / 100_000_000_000_000).ok()
    }
}

fn main() {
    black_box(shown as fn(usize, &Position, &Lending, &Meta) -> Shown);
    black_box(map::search::<Row> as fn(&std::collections::VecDeque<(usize, Row)>, &usize) -> Result<usize, usize>);
}

#[cfg(test)]
mod tests {
    use super::*;
    const UNIT: u64 = 100_000_000_000_000;

    fn row(first: u64, second: u64) -> Row {
        Row { a: [0; 11], first, b: [0; 3], second, c: [0; 6] }
    }
    fn lending(rows: Vec<(usize, Row)>, tree: bool) -> Lending {
        let rows = rows.into_iter();
        Lending { pad: [0; 11], rows: if tree { L1Map::Large(rows.collect()) } else { L1Map::Small(rows.collect()) } }
    }
    /// Token i has 2 * i decimals.
    fn meta() -> Meta {
        let token = |i: u8| base::Token { pre: [0; 9], sz_decimals: 9, decimals: 2 * i, rest: [0; 270] };
        Meta { spots: Vec::new(), tokens: (0..3).map(token).collect() }
    }

    #[test]
    fn both_sides_use_their_own_index_and_the_decimals() {
        let p = Position { first: (500, 1000), second: (70, 100) };
        for tree in [false, true] {
            let s = shown(1, &p, &lending(vec![(0, row(1, 1)), (1, row(UNIT * 3 / 2, UNIT * 2))], tree), &meta());
            assert_eq!((s.first, s.second), (Some((5.0, 15.0)), Some((0.7, 2.0))));
        }
    }
    #[test]
    fn missing_row_gives_nothing() {
        let p = Position { first: (1, 1), second: (1, 1) };
        for tree in [false, true] {
            // Token 9 is not in the metadata either, which is not looked at.
            let s = shown(9, &p, &lending(vec![(0, row(UNIT, UNIT))], tree), &meta());
            assert_eq!((s.first, s.second), (None, None));
        }
    }
    #[test]
    fn value_above_u64_drops_only_that_side() {
        let p = Position { first: (1, u64::MAX), second: (1, 1 << 63) };
        let s = shown(0, &p, &lending(vec![(0, row(UNIT, 2 * UNIT))], false), &meta());
        assert_eq!((s.first, s.second), (Some((1.0, u64::MAX as f64)), None));
    }
    #[test]
    #[should_panic(expected = "called `Option::unwrap()`")]
    fn token_without_metadata_panics() {
        let p = Position { first: (1, 1), second: (1, 1) };
        shown(3, &p, &lending(vec![(3, row(UNIT, UNIT))], false), &meta());
    }
}
