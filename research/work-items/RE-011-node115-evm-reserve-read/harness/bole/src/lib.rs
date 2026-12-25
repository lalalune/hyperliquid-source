//! Borrow-lend reserve store stand-in. Layouts follow the node reads; the math
//! follows the exchange reconstruction of 0x36a08b0, 0x36a09f0 and 0x36a0b30.
#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]

use std::collections::BTreeMap;
use std::collections::VecDeque;

pub const SCALE: u64 = 100_000_000_000_000;
pub const BPS: u64 = 10_000_000_000;

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum MathError {
    ZeroInputNonZeroOutput = 2,
    Overflow = 3,
}

/// Only the tag 1 with a word at +8 is observed.
pub enum Collateral {
    None,
    Ltv(u64),
    Other,
}

#[repr(C)]
pub struct Reserve {
    pub ltv: Collateral,
    pub oracle_px: u64,
    pub balance: u64,
    pub fees: [u64; 2],
    pub unread_30: [u64; 2],
    pub borrow_shares: u64,
    pub unread_48: [u64; 2],
    pub borrow_index: u64,
    pub supply_shares: u64,
    pub unread_68: [u64; 2],
    pub supply_index: u64,
    pub base_rate: u64,
    pub max_rate: u64,
    pub kink_rate: u64,
    pub optimal_utilization: u64,
    pub time: [u32; 3],
}
const _: () = assert!(size_of::<Reserve>() == 0xb0);


#[inline(always)]
fn shares_to_wei(shares: u64, index: u64, round_up: bool) -> Result<u64, MathError> {
    let scale = SCALE as u128;
    let product = u128::from(shares) * u128::from(index);
    let quotient = if round_up { product.div_ceil(scale) } else { product / scale };
    let output = u64::try_from(quotient).map_err(|_| MathError::Overflow)?;
    if shares == 0 && output != 0 {
        return Err(MathError::ZeroInputNonZeroOutput);
    }
    Ok(output)
}

#[inline(always)]
fn scaled_ratio(borrowed: u64, supplied: u64) -> Result<u64, MathError> {
    if supplied == 0 {
        return Ok(0);
    }
    let ratio = (u128::from(borrowed) * u128::from(SCALE)) / u128::from(supplied);
    if ratio > u128::from(u64::MAX) {
        Err(MathError::Overflow)
    } else {
        Ok((ratio as u64).min(SCALE))
    }
}

#[inline(always)]
fn segment(offset: u64, width: u64, start: u64, end: u64) -> Option<u64> {
    let scale = u128::from(SCALE);
    let fraction = (u128::from(offset) * scale).checked_div(u128::from(width))?;
    let span = end.checked_sub(start)?;
    let fraction = u64::try_from(fraction).ok()?;
    let increment = u64::try_from(u128::from(fraction) * u128::from(span) / scale).ok()?;
    start.checked_add(increment)
}

impl Reserve {
    #[inline(always)]
    pub fn utilization(&self) -> Result<u64, MathError> {
        let borrow = shares_to_wei(self.borrow_shares, self.borrow_index, true);
        let supply = shares_to_wei(self.supply_shares, self.supply_index, false);
        scaled_ratio(borrow?, supply?)
    }
    #[inline(always)]
    pub fn yearly_rate(&self) -> u64 {
        let util = self.utilization().unwrap_or(0);
        let mid = self.kink_rate;
        let kink = self.optimal_utilization;
        let upper = self.max_rate;
        if util == kink {
            std::hint::cold_path();
            return mid;
        }
        if util < kink {
            if let Some(rate) = segment(util, kink, self.base_rate, mid) {
                rate
            } else {
                std::hint::cold_path();
                mid
            }
        } else {
            if kink >= SCALE {
                return upper;
            }
            if let Some(rate) = segment(util - kink, SCALE - kink, mid, upper) {
                rate
            } else {
                std::hint::cold_path();
                upper
            }
        }
    }
}

/// Shape of 0x36a09f0, reached through a GOT slot.
#[inline(never)]
pub fn utilization_f64(reserve: &Reserve) -> Result<f64, MathError> {
    Ok(reserve.utilization()? as f64 / (SCALE as f64))
}

/// Sorted map: a ring while small, a tree when large.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
const _: () = assert!(size_of::<L1Map<u64, Reserve>>() == 0x20 && size_of::<(u64, Reserve)>() == 0xb8);

impl<K: Ord, V> L1Map<K, V> {
    // generic, no inline hint
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Ring(ring) => search(ring, key).is_ok(),
            Self::Tree(tree) => tree.contains_key(key),
        }
    }
    // generic, no inline hint
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(ring) => search(ring, key).ok().and_then(|i| ring.get(i).map(|(_, v)| v)),
            Self::Tree(tree) => tree.get(key),
        }
    }
}

#[inline]
fn search<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    ring.binary_search_by(|(k, _)| k.cmp(key))
}

#[repr(C)]
pub struct BoleState {
    pub unread_00: [u64; 11],
    pub reserves: L1Map<u64, Reserve>,
    pub fee_rate: u64,
}
const _: () = assert!(std::mem::offset_of!(BoleState, fee_rate) == 0x78);
