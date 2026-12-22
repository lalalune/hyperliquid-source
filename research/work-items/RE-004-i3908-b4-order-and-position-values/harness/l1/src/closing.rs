#![forbid(unsafe_code)]
//! Largest order sizes per side once the reducible position is included.

use std::cmp::Ordering;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

/// Size hint passed by value: tag byte 1, a flag at `+0x01`, size at `+0x08`.
#[derive(Clone, Copy)]
pub enum Limit {
    None,
    Capped { flag: bool, size: u64 },
}

#[repr(C)]
pub struct Resting {
    pub words: [u64; 4],
}

#[repr(C)]
pub struct State {
    pub pad: [u64; 21],   // +0x00
    pub resting: Resting, // +0xa8
}

/// Exported (GOT-called) boundary behind slot `0x64e5b20` (body not modelled).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn max_sizes(
    state: &State,
    asset: usize,
    user: User,
    side: Side,
    px: u64,
    limit: Limit,
    extra: (u64, u64),
    scale: f64,
) -> (u64, u64) {
    black_box((state as *const _ as usize, asset, user, side as u8, px, limit, extra, scale));
    (black_box(0), black_box(0))
}

/// Exported (GOT-called) boundary behind slot `0x64e8ba0` (body not modelled).
#[inline(never)]
pub fn resting_sizes(resting: &Resting, mut user: User, asset: usize, side: Side) -> (u64, u64) {
    black_box(&mut user);
    black_box((resting, asset, side as u8));
    (black_box(0), black_box(0))
}

fn signed(value: u64) -> i64 {
    crate::qtys::Signed::from_unsigned(value).0
}

/// Signed position size.
pub struct Szi(pub i64);

impl Szi {
    fn closing_side(&self) -> Option<Side> {
        match self.0.cmp(&0) {
            Ordering::Equal => None,
            Ordering::Greater => Some(Side::Ask),
            Ordering::Less => Some(Side::Bid),
        }
    }

    fn size(&self) -> u64 {
        self.0.unsigned_abs()
    }
}

impl State {
    /// Part of the position that an order on `side` can still reduce.
    #[inline(always)]
    fn closable(&self, user: &User, asset: &usize, side: Side, szi: &Szi) -> i64 {
        let (_, resting) = resting_sizes(&self.resting, *user, *asset, side);
        if szi.closing_side() == Some(side) {
            signed(szi.size()) - signed(resting)
        } else {
            0
        }
    }
}

fn run(side: Side, f: impl Fn(Side) -> (i64, i64)) -> (i64, i64) {
    #[inline(never)]
    fn call(f: &dyn Fn(Side) -> (i64, i64), side: Side) -> (i64, i64) {
        black_box(f)(side)
    }
    call(&f, side)
}

/// Target `0x2ef3f00` (333 B) is the closure body.
#[inline(never)]
pub fn max_sizes_with_close(
    state: &State,
    asset: usize,
    user: User,
    px: u64,
    szi: Szi,
    extra: (u64, u64),
    side: Side,
) -> (i64, i64) {
    run(side, |side| {
        let (a, b) = max_sizes(
            state,
            asset,
            user,
            side,
            px,
            Limit::Capped { flag: false, size: szi.size() + 1 },
            extra,
            0.0,
        );
        let closable = state.closable(&user, &asset, side, &szi);
        (signed(a).max(closable), signed(b).max(closable))
    })
}

#[inline(never)]
pub fn anchor() {
    black_box(max_sizes_with_close as fn(&State, usize, User, u64, Szi, (u64, u64), Side) -> (i64, i64));
}
