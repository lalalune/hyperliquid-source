//! Node #115 raw-equal clean-room rebuilds for three zero-relocation `fees` FDEs:
//! - `0x3d25c00..0x3d25c32` (50 B): `spot_default` (lazy miss initializer at `0x64fd958`)
//! - `0x44e9f40..0x44e9f8d` (77 B): `perp_default` (lazy miss initializer at `0x64fda80`)
//! - `0x36e1b90..0x36e1bff` (111 B): `and_then_or_clear` on 3-slice `Chain` (`f64` fee rates)

use std::collections::{BTreeMap, VecDeque};
use std::iter::Chain;
use std::slice::Iter;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    #[inline(always)]
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

pub struct MapWithTotal {
    pub map: L1Map<u64, u64>,
    pub total: u64,
}

impl Default for MapWithTotal {
    #[inline(always)]
    fn default() -> Self {
        Self {
            map: L1Map::default(),
            total: 0,
        }
    }
}

pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

impl Default for Time {
    #[inline(always)]
    fn default() -> Self {
        Self {
            date: 0x00f6_401a,
            secs: 0,
            frac: 0,
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct SpotUserDefault {
    pub first: L1Map<u64, u64>,
    pub second: L1Map<u64, u64>,
    pub scaled: u64,
    pub raw: u64,
}

#[derive(Default)]
pub struct PerpUserDefault {
    pub extra: u64,
    pub first: MapWithTotal,
    pub second: L1Map<u64, u64>,
    pub time: Time,
    pub scaled: u64,
    pub raw: u64,
    pub notional: u64,
}

#[inline(never)]
pub fn spot_default() -> SpotUserDefault {
    SpotUserDefault::default()
}

#[inline(never)]
pub fn perp_default() -> PerpUserDefault {
    PerpUserDefault::default()
}

type RateChain3<'a> = Chain<Chain<Iter<'a, f64>, Iter<'a, f64>>, Iter<'a, f64>>;

#[inline(never)]
pub fn chain3_and_then_or_clear<'a>(opt: &mut Option<RateChain3<'a>>) -> Option<&'a f64> {
    let item = opt.as_mut()?.next();
    if item.is_none() {
        *opt = None;
    }
    item
}
