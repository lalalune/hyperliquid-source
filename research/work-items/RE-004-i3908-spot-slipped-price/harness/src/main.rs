#![forbid(unsafe_code)]
//! Spot price moved by a fraction and rounded to the tick (node #115, 0x3695f00).
//! Names are inferred. Static reconstruction. MIT.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;

#[repr(C)]
pub struct Token {
    prefix: [usize; 9],
    size: u8,
    wei: u8,
    gap: [u8; 6],
    spots: Vec<usize>,
    tail: [u8; 240],
}
#[repr(C)]
pub struct Spot {
    base: usize,
    quote: usize,
    tail: [u64; 2],
}
#[repr(C)]
pub struct Meta {
    spots: Vec<Spot>,
    tokens: Vec<Token>,
}

#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

impl Meta {
    /// First pair of the token whose quote is token 0.
    #[inline]
    fn main_spot(&self, token: usize) -> Option<usize> {
        self.token(token).spots.iter().copied().find(|&s| self.spot(s).quote == 0)
    }
    /// Boundary for the tick size `0x3be2a50`. The stand-in returns a power of ten kept in the pair row.
    #[inline(never)]
    fn tick(&self, spot: usize, px: u64) -> NonZeroU64 {
        let (meta, spot, _) = black_box((self, spot, px));
        NonZeroU64::new(meta.spots[spot].tail[0]).unwrap()
    }
}

#[repr(C)]
pub struct Row {
    head: [u64; 2],
    px: u64,
    rest: [u64; 19],
}
/// Sorted map kept in a deque while small and in a B-tree afterwards.
pub enum Map {
    Deque(VecDeque<(usize, Row)>),
    Tree(BTreeMap<usize, Row>),
}
/// Boundary for the deque search `0x4556410`.
#[inline(never)]
fn search(rows: &VecDeque<(usize, Row)>, key: &usize) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}
impl Map {
    #[inline]
    fn get(&self, key: &usize) -> Option<&Row> {
        match self {
            Map::Tree(tree) => tree.get(key),
            Map::Deque(rows) => match search(rows, key) {
                Ok(i) => rows.get(i).map(|row| &row.1),
                Err(_) => None,
            },
        }
    }
}
#[repr(C)]
pub struct Prices {
    head: [u64; 11],
    rows: Map,
}

/// Only the values of the two refusals used here are observed (9 and 10).
#[derive(Debug, PartialEq)]
#[repr(u8)]
pub enum Refusal {
    R0, R1, R2, R3, R4, R5, R6, R7, R8,
    NoRow = 9,
    NoSpot = 10,
}

/// Float to unsigned: negatives and non-finite values give 0, large values saturate.
#[inline]
fn to_units(x: f64) -> u64 {
    let x = x.max(0.0);
    let x = if !x.is_finite() {
        0.0
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    };
    x as u64
}

/// `flag` lowers the price by the fraction and rounds up one tick; otherwise the price is raised and rounded down.
#[inline(never)]
fn slipped_price(prices: &Prices, token: usize, flag: bool, meta: &Meta, slip: f64) -> Result<(usize, NonZeroU64), Refusal> {
    let row = prices.rows.get(&token).ok_or(Refusal::NoRow)?;
    let px = row.px;
    let spot = meta.main_spot(token).ok_or(Refusal::NoSpot)?;
    let slip = if flag { -slip } else { slip };
    let raw = to_units((px as f64 * (1.0 + slip)).round()).max(1);
    let tick = meta.tick(spot, raw);
    let n = raw / tick;
    let n = if flag { n.saturating_add(1) } else { n };
    Ok((spot, NonZeroU64::new(n.saturating_mul(tick.get()).max(1)).unwrap()))
}

fn main() {
    black_box(slipped_price as fn(&Prices, usize, bool, &Meta, f64) -> Result<(usize, NonZeroU64), Refusal>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn meta(tick: u64) -> Meta {
        let token = |spots| Token { prefix: [0; 9], size: 0, wei: 0, gap: [0; 6], spots, tail: [0; 240] };
        let spot = |base, quote| Spot { base, quote, tail: [tick, 0] };
        Meta { spots: vec![spot(1, 2), spot(1, 0)], tokens: vec![token(vec![]), token(vec![0, 1]), token(vec![0]), token(vec![9])] }
    }
    fn both(px: u64) -> [Prices; 2] {
        let row = || Row { head: [0; 2], px, rest: [0; 19] };
        let keys = [1usize, 2, 3, 50];
        [
            Prices { head: [0; 11], rows: Map::Deque(keys.iter().map(|&k| (k, row())).collect()) },
            Prices { head: [0; 11], rows: Map::Tree(keys.iter().map(|&k| (k, row())).collect()) },
        ]
    }
    fn run(px: u64, tick: u64, flag: bool, slip: f64) -> u64 {
        let [a, b] = both(px).map(|p| slipped_price(&p, 1, flag, &meta(tick), slip).unwrap());
        assert_eq!(a, b);
        assert_eq!(a.0, 1);
        a.1.get()
    }
    #[test]
    fn layout() {
        assert_eq!((size_of::<Row>(), size_of::<(usize, Row)>(), offset_of!(Row, px)), (0xb0, 0xb8, 0x10));
        assert_eq!((offset_of!(Prices, rows), offset_of!(Token, spots), size_of::<Token>()), (0x58, 0x50, 0x158));
        assert_eq!(size_of::<Result<(usize, NonZeroU64), Refusal>>(), 16);
    }
    #[test]
    fn rounds_to_the_tick() {
        assert_eq!(run(1000, 100, false, 0.05), 1000);
        assert_eq!(run(1000, 100, false, 0.1), 1100);
        assert_eq!(run(1000, 100, true, 0.05), 1000);
        assert_eq!(run(1000, 100, true, 0.1), 1000); // 900 is on the tick and still moves up one
    }
    #[test]
    fn extremes() {
        assert_eq!(run(5, 100, false, 0.0), 1);
        assert_eq!(run(1000, 1, true, 2.0), 2);
        assert_eq!(run(1000, 1, false, f64::NAN), 1);
        assert_eq!(run(1000, 1, false, f64::INFINITY), 1);
        assert_eq!(run(1000, 1, false, 1e300), u64::MAX);
        assert_eq!(run(u64::MAX, 10, true, 0.0), u64::MAX);
    }
    #[test]
    fn refusals() {
        for p in both(7) {
            assert_eq!(slipped_price(&p, 4, false, &meta(1), 0.0), Err(Refusal::NoRow));
            assert_eq!(slipped_price(&p, 2, false, &meta(1), 0.0), Err(Refusal::NoSpot));
        }
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        let _ = slipped_price(&both(7)[0], 50, false, &meta(1), 0.0);
    }
    #[test]
    #[should_panic]
    fn unknown_pair() {
        let _ = slipped_price(&both(7)[0], 3, false, &meta(1), 0.0);
    }
}
