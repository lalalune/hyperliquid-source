// SPDX-License-Identifier: MIT
//! Spot dust filter on Linux x86-64 node #115, 0x38d9ee0.
//! Reuses the MIT SpotMeta layout probe and RE-001-parallel-nested-3c6e0e0
//! collection rule, here on the per-account output of a real IndexMap scan.
#![forbid(unsafe_code)]

#[path = "../../../../src/node115-base/src/l1_map.rs"]
pub mod map;
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct SpotBalance {
    pub total: u64,
    pub hold: u64,
    pub entry_ntl: u64,
}
pub type BalanceMap = map::L1Map<usize, SpotBalance>;
#[allow(dead_code)]
#[path = "../../../../src/node115-assets/src/scaled_product.rs"]
mod scaled_product;

use chrono::NaiveDateTime;
use map::L1Map;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

pub type Address = [u8; 20];

/// #115 tests a four-byte native-token tag and reads the index at +8.
#[derive(Default)]
#[repr(C)]
pub struct NativeToken {
    pub tag: u32,
    pub index: usize,
}
impl NativeToken {
    fn selects(&self, index: usize) -> bool {
        self.tag == 1 && index == self.index
    }
}
#[repr(C)]
pub struct Spot {
    pub native_token: NativeToken,
    pub meta: Meta,
    pub unobserved: [u8; 0x5c8 - 0x40],
    pub opted_out: BTreeSet<Address>,
}
#[derive(Default)]
#[repr(C)]
pub struct Meta {
    pub pairs: Vec<Pair>,
    pub tokens: Vec<TokenInfo>,
}

#[repr(C)]
pub struct Pair {
    pub base: usize,
    pub quote: usize,
    pub unobserved: [u8; 16],
}

#[repr(C)]
// Unknown field ranges preserve the observed offsets and stride.
pub struct TokenInfo {
    pub before_spec: [u8; 0x30],
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub gap: [u8; 6],
    pub spots: Vec<usize>,
    pub before_time: [u8; 0x120 - 0x68],
    pub deploy_time: NaiveDateTime,
    pub after_time: [u8; 0x158 - 0x12c],
}

impl Meta {
    fn info(&self, token: usize) -> &TokenInfo {
        self.tokens.get(token).unwrap()
    }
    fn usdc_pair(&self, token: usize) -> Option<usize> {
        self.info(token)
            .spots
            .iter()
            .find(|&&p| self.pairs[p].quote == 0)
            .copied()
    }
}
impl TokenInfo {
    fn checked_lot(&self) -> Option<u64> {
        10u64.checked_pow(self.wei_decimals.checked_sub(self.sz_decimals)?.into())
    }
}

type Side = L1Map<i64, [u64; 16]>;
#[repr(C)]
pub struct Book {
    pub before_sides: [u8; 0xa8],
    pub sides: [Side; 2],
    pub after_sides: [u8; 0x38],
}

/// 0x46dfb90 takes the first signed price key on each side.
#[inline(never)]
fn first_prices(sides: &[Side; 2]) -> [Option<NonZeroU64>; 2] {
    fn first(side: &Side) -> Option<NonZeroU64> {
        NonZeroU64::new(side.iter().next()?.0.unsigned_abs())
    }
    [first(&sides[0]), first(&sides[1])]
}

/// 0x434f660. Reuse the integrated checked product and overflow fallback.
#[inline(never)]
pub fn value(amount: u64, token: usize, price: u64, meta: &Meta) -> Option<u64> {
    let scale = if token == 0 {
        1
    } else {
        meta.info(token).checked_lot().unwrap()
    };
    let (ok, amount) =
        scaled_product::token_mul_floor(amount, price, NonZeroU64::new(scale).unwrap());
    (ok != 0).then_some(amount)
}

#[repr(C)]
pub struct Dust<'a> {
    pub spot: &'a Spot,
    pub meta: &'a Meta,
    pub books: &'a Vec<Book>,
    pub mode: &'a u8,
    pub now: &'a NaiveDateTime,
}

pub type DustRow = (Address, L1Map<usize, u64>);

impl Dust<'_> {
    /// 0x38d9ee0. Return a whole user row only if some balance can be swept.
    #[inline(never)]
    pub fn filter(&self, user: &Address, balances: &L1Map<usize, SpotBalance>) -> Option<DustRow> {
        self.select(user, balances).map(|rows| (*user, rows))
    }
}

mod sweep {
    use super::*;
    impl Dust<'_> {
        #[inline]
        pub(crate) fn select(
            &self,
            user: &Address,
            balances: &BalanceMap,
        ) -> Option<L1Map<usize, u64>> {
            if *user == Address::default()
                || *user == [0xee; 20]
                || *user == [0xfe; 20]
                || self.spot.opted_out.contains(user)
            {
                return None;
            }
            let mut selected = L1Map::new();
            for (&token, balance) in balances {
                if token == 0 || self.spot.native_token.selects(token) {
                    continue;
                }
                let Some(pair) = self.meta.usdc_pair(token) else {
                    continue;
                };
                let sides = &self.books[pair].sides;
                #[cfg(test)]
                let prices = cases::observe(pair).unwrap_or_else(|| first_prices(sides));
                #[cfg(not(test))]
                let prices = first_prices(sides);
                let [a, b] = prices.map(|p| p.map_or(0, NonZeroU64::get));
                let missing = (a == 0) | (b == 0);
                let mid = (a & b).wrapping_add((a ^ b) >> 1);
                if missing | (mid == 0) {
                    continue;
                };
                let amount = balance.total;
                let Some(notional) = value(amount, token, mid, self.meta) else {
                    continue;
                };
                let info = self.meta.info(token);
                let lot = info.checked_lot().unwrap();
                let limit = if *self.mode == 2 {
                    let deploy = info.deploy_time;
                    if *self.now >= period::deadline(&deploy, 1_209_600.) {
                        100_000_000_000
                    } else {
                        1_000_000_000
                    }
                } else {
                    100_000_000
                };
                if amount > 0 && amount < lot && notional <= limit && balance.available(amount) {
                    selected.insert(token, amount);
                }
            }
            if selected.is_empty() {
                None
            } else {
                Some(selected)
            }
        }
    }
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Spot, opted_out) == 0x5c8);
    assert!(size_of::<TokenInfo>() == 0x158);
    assert!(offset_of!(TokenInfo, sz_decimals) == 0x48);
    assert!(offset_of!(TokenInfo, deploy_time) == 0x120);
    assert!(size_of::<Pair>() == 0x20 && size_of::<Book>() == 0x120);
    assert!(size_of::<SpotBalance>() == 24);
    assert!(size_of::<Option<DustRow>>() == 56);
    assert!(offset_of!(Meta, tokens) == 0x18);
    assert!(offset_of!(TokenInfo, spots) == 0x50);
    assert!(offset_of!(Book, sides) == 0xa8);
    assert!(offset_of!(UserState, balances) == 0);
    assert!(size_of::<UserState>() == 0x50);
    assert!(size_of::<Dust>() == 0x28);
};

use rayon::prelude::*;
use std::collections::VecDeque;

// RE-001-parallel-nested-3c6e0e0 supplies the packing rule. An IndexMap
// already has unique keys. Separate tests exercise duplicate rows.
impl<K: Ord + Send, V: Send> FromParallelIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_par_iter<I: IntoParallelIterator<Item = (K, V)>>(par_iter: I) -> Self {
        let mut v: Vec<(K, V)> = par_iter.into_par_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::pack(v)
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn pack(v: Vec<(K, V)>) -> Self {
        if v.len() > map::SMALL_CAPACITY_THRESHOLD {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

#[repr(C)]
pub struct UserState {
    pub balances: BalanceMap,
    pub other: [u64; 6],
}
/// 0x3bf7ab5 supplies the filter environment and the user table.
pub fn collect(
    states: &indexmap::IndexMap<Address, UserState>,
    env: &Dust,
) -> L1Map<Address, L1Map<usize, u64>> {
    states
        .par_iter()
        .filter_map(|(user, b)| env.filter(user, &b.balances))
        .collect()
}

mod available {
    use super::*;
    impl SpotBalance {
        pub fn available(&self, amount: u64) -> bool {
            self.hold
                .checked_add(amount)
                .is_some_and(|sum| sum <= self.total)
        }
    }
}

#[cfg(test)]
mod cases;
