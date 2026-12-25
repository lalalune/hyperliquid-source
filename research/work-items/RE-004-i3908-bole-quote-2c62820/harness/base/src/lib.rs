pub mod l1_map;

use l1_map::L1Map;
use std::hint::black_box;
use std::panic::Location;

/// GOT 0x64e4ea8 (foundation overflow_event 0x4524e40); body not modelled.
#[inline(never)]
pub fn overflow_event(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

#[derive(Clone, Copy, Default)]
pub struct Time {
    pub ms: u64,
    pub ns: u32,
}

#[derive(Clone, Copy)]
pub struct Side {
    pub total: u64,
    pub cap: u64,
    pub user_cap: u64,
    pub index: u64,
}

/// bole reserve, 0xb0 bytes (field names inferred; offsets observed).
#[derive(Clone, Copy)]
pub struct Reserve {
    pub ltv: Option<u64>,
    pub price: u64,
    pub cash: u64,
    pub fee: u64,
    pub pending: u64,
    pub w30: u64,
    pub w38: u64,
    pub sides: [Side; 2],
    pub curve: [u64; 4],
    pub updated: Time,
}

#[derive(Clone, Copy, Default)]
pub struct Leg {
    pub carried: u64,
    pub shares: u64,
}

/// Borrow leg then supply leg.
#[derive(Clone, Copy, Default)]
pub struct Position {
    pub legs: [Leg; 2],
}

#[derive(Clone)]
pub struct UserBole {
    pub positions: L1Map<u64, Position>,
    pub extra: [u64; 3],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token(pub u64);

pub struct Registry {
    pub reserves: L1Map<Token, Reserve>,
    pub param: u64,
    pub target_check: bool,
}

impl Registry {
    pub fn reserve(&self, token: u64) -> Option<&Reserve> {
        self.reserves.get(&Token(token))
    }

    pub fn has(&self, token: u64) -> bool {
        self.reserves.contains_key(&Token(token))
    }
}

pub struct Pools<'a> {
    pub reserves: L1Map<u64, Reserve>,
    pub registry: &'a Registry,
}

pub struct Meta(pub u64);

/// GOT 0x64e7830 (0x36a0040), track_caller.
#[inline(never)]
#[track_caller]
pub fn equity(reserve: &Reserve) -> Result<u64, u8> {
    black_box((reserve, Location::caller()));
    black_box(Err(3))
}

/// GOT 0x64e7848 (0x36a0fe0).
#[inline(never)]
pub fn target_delta(reserve: &Reserve, is_borrow: bool, target: u64) -> Result<u64, u8> {
    black_box((reserve, is_borrow, target));
    black_box(Err(3))
}

/// GOT 0x64e7840 (0x36939f0): Ok is the niche value 13.
#[inline(never)]
pub fn min_leg(positions: &L1Map<u64, Position>, token: u64, is_borrow: bool, reserve: &Reserve, meta: &Meta) -> Result<(), Refusal> {
    black_box((positions, token, is_borrow, reserve, meta));
    black_box(Err(Refusal::Conversion))
}

/// GOT 0x64e7838 (0x36945b0): Ok is the niche value 17.
#[inline(never)]
pub fn direction(after: &UserBole, before: &UserBole, equity: u64, token: u64, is_borrow: bool, decrease: bool, reserve: &Reserve) -> Result<(), DirError> {
    black_box((after, before, equity, token, is_borrow, decrease, reserve));
    black_box(Err(DirError::D0))
}

/// GOT 0x64e7828 (0x36a0200).
#[inline(never)]
pub fn accrue(reserve: &mut Reserve, now: &Time, param: u64) {
    black_box((reserve, now, param));
}

/// GOT 0x64e7850 (0x369ff10).
#[inline(never)]
pub fn utilization(reserve: &Reserve) -> Result<u64, u8> {
    black_box(reserve);
    black_box(Err(3))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Refusal {
    U0, Unhealthy, U2, U3, Utilization, U5, U6, BelowMinimum, Exceeds, U9, U10, U11, Conversion,
}

/// Error of 0x36945b0: 17 values, success takes the niche 17.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DirError {
    D0, D1, D2, D3, D4, D5, D6, D7, D8, D9, D10, D11, D12, D13, D14, D15, D16,
}
