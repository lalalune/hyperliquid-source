//! RE-010 layout probe for the user-leg minimum at #115 0x36939f0.
//! Names and the unread words are assumptions. Offsets, rounding and status
//! values are those recorded in ../RE-010-node115-exchange-leg/README.md.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};

const SCALE: u64 = 100_000_000_000_000;
const MIN_NOTIONAL: u64 = 100_000_000;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|at| rows.get(at).map(|(_, v)| v)),
            Self::Large(tree) => tree.get(key),
        }
    }
}

#[repr(C)]
pub struct Leg {
    carried: u64,
    shares: u64,
}

/// Borrow then supply.
pub struct Position([Leg; 2]);

#[repr(C)]
pub struct Side {
    unread: [u64; 3],
    index: u64,
}

#[repr(C)]
pub struct Reserve {
    unread: [u64; 2],
    price: u64,
    more: [u64; 5],
    sides: [Side; 2],
}

pub struct Metadata(u64);

#[repr(u8)]
pub enum MathError {
    ZeroInput = 2,
    Overflow = 3,
    DivisionByZero = 6,
}

/// Only 7 and 12 are produced. Success takes the niche value 13.
#[repr(u8)]
pub enum Refusal {
    U0, U1, U2, U3, U4, U5, U6,
    BelowMinimum,
    U8, U9, U10, U11,
    Conversion,
}

impl From<MathError> for Refusal {
    #[inline(always)]
    fn from(_: MathError) -> Self {
        Self::Conversion
    }
}

#[inline(always)]
fn mul_div(input: u64, by: u64, divisor: u64, up: bool) -> Result<u64, MathError> {
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let product = input as u128 * by as u128;
    let divisor = divisor as u128;
    let quotient = if up { product.div_ceil(divisor) } else { product / divisor };
    u64::try_from(quotient)
        .map_err(|_| MathError::Overflow)
        .and_then(|out| {
            if input == 0 && out != 0 {
                return Err(MathError::ZeroInput);
            }
            Ok(out)
        })
}

/// Opaque stand-in for 0x4217e60, compared in the earlier leg packet.
#[inline(never)]
fn rounded(amount: u64, token: u64, price: u64, up: bool, meta: &Metadata) -> Option<u64> {
    std::hint::black_box((amount, token, price, up, meta));
    std::hint::black_box(None)
}

#[inline(always)]
fn leg_wei(
    map: &L1Map<u64, Position>,
    token: u64,
    borrow: bool,
    index: u64,
) -> Result<Option<u64>, MathError> {
    let Some(position) = map.get(&token) else {
        return Ok(None);
    };
    let wei = mul_div(position.0[!borrow as usize].shares, index, SCALE, borrow)?;
    Ok((wei != 0).then_some(wei))
}

#[inline(never)]
pub fn check_leg(
    map: &L1Map<u64, Position>,
    token: u64,
    borrow: bool,
    reserve: &Reserve,
    meta: &Metadata,
) -> Result<(), Refusal> {
    let index = reserve.sides[!borrow as usize].index;
    if let Some(wei) = leg_wei(map, token, borrow, index)? {
        let minimum =
            rounded(MIN_NOTIONAL, token, reserve.price, true, meta).ok_or(Refusal::Conversion)?;
        if wei < minimum {
            return Err(Refusal::BelowMinimum);
        }
    }
    Ok(())
}

/// Other users of the two callees, as in #115. Without them LLVM inlines the
/// search and specializes the constant arguments.
pub fn other_rounding(a: u64, t: u64, p: u64, up: bool, meta: &Metadata) -> Option<u64> {
    rounded(a, t, p, up, meta)
}
pub fn other_search(map: &L1Map<u64, Position>, token: u64) -> bool {
    map.get(&token).is_some()
}
pub fn another_search(map: &L1Map<u64, Position>, token: u64) -> Option<u64> {
    map.get(&token).map(|p| p.0[0].carried)
}
