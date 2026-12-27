pub mod l1_map;

use l1_map::L1Map;
use std::hint::black_box;
use std::panic::Location;

/// GOT 0x64e4ea8 (0x4524e40); body not modelled.
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

pub const SCALE: u64 = 100_000_000_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Error { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12 }

/// Error of the arithmetic, equity and direction helpers: 17 values, success takes the niche 17.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum MathError { D0, D1, ZeroInput, Overflow, D4, Underflow, DivisionByZero, D7, D8, D9, D10, D11, D12, D13, D14, D15, D16 }

impl From<MathError> for Error {
    fn from(_: MathError) -> Self { Error::E12 }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Units(pub u64);

#[inline(always)]
pub fn mul_div(input: Units, by: u64, divisor: u64, up: bool) -> Result<Units, MathError> {
    let product = input.0 as u128 * by as u128;
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let divisor = divisor as u128;
    let quotient = if up { product.div_ceil(divisor) } else { product / divisor };
    let out = u64::try_from(quotient).map_err(|_| MathError::Overflow)?;
    if input.0 == 0 && out != 0 {
        return Err(MathError::ZeroInput);
    }
    Ok(Units(out))
}

impl Units {
    #[inline]
    #[track_caller]
    pub fn plus_reported(self, rhs: Self) -> Self {
        match self.0.checked_add(rhs.0) {
            Some(v) => Units(v),
            None => {
                quantity_alert(0, Location::caller());
                Units(self.0.saturating_add(rhs.0))
            }
        }
    }
    #[inline]
    pub fn add_reported(&mut self, rhs: Self) {
        match self.0.checked_add(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                quantity_alert(0, Location::caller());
                self.0 = self.0.saturating_add(rhs.0);
            }
        }
    }
    #[inline]
    pub fn sub_checked(&mut self, rhs: Self) -> Result<(), MathError> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => {
                self.0 = v;
                Ok(())
            }
            None => Err(MathError::Underflow),
        }
    }
}

/// 12 bytes, alignment 4, like chrono's NaiveDateTime.
#[derive(Clone, Copy)]
pub struct Time {
    pub date: std::num::NonZeroI32,
    pub secs: u32,
    pub frac: u32,
}

#[derive(Clone, Copy)]
pub struct Side {
    pub total: Units,
    pub cap: Units,
    pub user_cap: Units,
    pub index: u64,
}

/// Borrow side, then supply side.
#[inline(always)]
fn pick(sides: &mut (Side, Side), borrow: bool) -> &mut Side {
    if borrow { &mut sides.0 } else { &mut sides.1 }
}

#[derive(Clone, Copy)]
pub struct Curve(pub [u64; 4]);

/// Reserve row, 0xb0 bytes (field names inferred; offsets observed).
#[derive(Clone)]
pub struct Reserve {
    pub cash: Units,
    pub fee: Units,
    pub pending: u64,
    pub w30: u64,
    pub w38: u64,
    pub sides: (Side, Side),
    pub curve: Curve,
    pub updated: Time,
    pub price: std::num::NonZeroU64,
    pub ltv: Option<u64>,
}

impl Reserve {
    pub fn side(&mut self, borrow: bool) -> &mut Side {
        pick(&mut self.sides, borrow)
    }
}

#[derive(Clone, Copy, Default)]
pub struct Leg {
    pub amount: Units,
    pub shares: Units,
}

/// Borrow leg then supply leg.
#[derive(Clone, Copy, Default)]
pub struct Position {
    pub legs: [Leg; 2],
}

/// Three words behind the map, copied as one block; not decoded.
#[derive(Clone, Copy)]
pub struct Extra(pub [u64; 3]);

/// The map is at offset 0 and `extra` at 0x20. `extra` is declared first because the node copies it first.
#[derive(Clone)]
pub struct UserBole {
    pub extra: Extra,
    pub positions: L1Map<u64, Position>,
}
impl UserBole {
    #[inline(always)]
    pub fn pos(&self) -> &L1Map<u64, Position> { &self.positions }
    #[inline(always)]
    pub fn pos_mut(&mut self) -> &mut L1Map<u64, Position> { &mut self.positions }
}

pub struct Reserves {
    pub reserves: L1Map<u64, Reserve>,
    pub param: u64,
    pub target_check: bool,
}

impl Reserves {
    pub fn reserve(&self, token: u64) -> Option<&Reserve> {
        self.reserves.get(&token)
    }
}

pub struct Meta(pub u64);

/// GOT 0x64e7830 (0x36a0040), track_caller.
#[inline(never)]
#[track_caller]
pub fn equity(reserve: &Reserve) -> Result<u64, MathError> {
    black_box((reserve, Location::caller()));
    black_box(Err(MathError::Overflow))
}

/// GOT 0x64e7840 (0x36939f0): Ok is the niche value 13.
#[inline(never)]
pub fn min_leg(positions: &L1Map<u64, Position>, token: u64, borrow: bool, reserve: &Reserve, meta: &Meta) -> Result<(), Error> {
    black_box((positions, token, borrow, reserve, meta));
    black_box(Err(Error::E12))
}

/// GOT 0x64e7838 (0x36945b0): Ok is the niche value 17.
#[inline(never)]
pub fn direction(after: &UserBole, before: &UserBole, equity: u64, token: u64, borrow: bool, reduce: bool, reserve: &Reserve) -> Result<(), MathError> {
    black_box((after, before, equity, token, borrow, reduce, reserve));
    black_box(Err(MathError::D0))
}

/// GOT 0x64e7828 (0x36a0200).
#[inline(never)]
pub fn accrue(reserve: &mut Reserve, now: &Time, param: u64) {
    black_box((reserve, now, param));
}

/// GOT 0x64e7850 (0x369ff10).
#[inline(never)]
pub fn utilization(reserve: &Reserve) -> Result<u64, MathError> {
    black_box(reserve);
    black_box(Err(MathError::Overflow))
}

/// More users of the reserve map, so its search helpers stay shared (build device).
#[inline(never)]
pub fn company_a(r: &Reserves, a: u64, b: u64) -> u64 {
    r.reserves.get(&a).map_or(1, |p| p.cash.0) ^ r.reserves.get(&b).map_or(2, |p| p.fee.0)
}
#[inline(never)]
pub fn company_b(r: &Reserves, a: u64) -> bool {
    r.reserves.contains_key(&a)
}
