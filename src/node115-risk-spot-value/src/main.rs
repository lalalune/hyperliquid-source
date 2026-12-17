#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        SmallMap::Small(VecDeque::new())
    }
}

pub enum SmallIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<K, V> SmallMap<K, V> {
    #[inline]
    pub fn iter(&self) -> SmallIter<'_, K, V> {
        match self {
            SmallMap::Small(r) => SmallIter::Small(r.iter()),
            SmallMap::Large(t) => SmallIter::Large(t.iter()),
        }
    }
}

impl<'a, K, V> Iterator for SmallIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            SmallIter::Small(it) => it.next().map(|(k, v)| (k, v)),
            SmallIter::Large(it) => {
                std::hint::cold_path();
                it.next()
            }
        }
    }
}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct Wei(pub u64);

impl std::ops::AddAssign for Wei {
    #[inline]
    #[track_caller]
    fn add_assign(&mut self, rhs: Wei) {
        if self.0.checked_add(rhs.0).is_none() {
            ext::report(false);
        }
        self.0 = self.0.saturating_add(rhs.0);
    }
}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct TokenBalance {
    pub total_wei: Wei,
    pub hold_wei: Wei,
    pub entry_ntl: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct SpotUserState {
    pub balances: SmallMap<usize, TokenBalance>,
    pub rest: [u64; 6],
}

#[repr(C)]
pub struct TokenInfo {
    pub head: [u64; 6],
    pub name: String,
    pub before_markets: [u8; 8],
    pub markets: Vec<usize>,
    pub tail: [u8; 0x158 - 0x68],
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x10],
    pub markets: Vec<Market>,
    pub tokens: Vec<TokenInfo>,
    pub gap: [u8; 0x18],
    pub first: IndexMap<usize, usize>,
    pub second: IndexMap<usize, usize>,
    pub unknown: [u8; 0x48],
    pub records: IndexMap<usize, Record>,
    pub mid: [u8; 0x370 - 0x178],
    pub user_states: IndexMap<[u8; 20], SpotUserState>,
}

static EMPTY_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);

mod price;
use price::{Market, PriceOps, Record};

pub mod clearinghouse {
    use super::*;
impl SpotClearinghouse {
    #[inline(never)]
    pub fn spot_value(&self, user: &[u8; 20], ctx: &mut dyn PriceOps) -> u64 {
        let state = self.user_states.get(user).unwrap_or(&EMPTY_STATE);
        let mut total = Wei(0);
        for (&token, bal) in state.balances.iter() {
            let amount = bal.total_wei.0;
            let v = if token == 0 {
                amount / 100
            } else {
                match self.token_px(token, ctx) {
                    None => 0,
                    Some(px) => {
                        let x = ctx.value(self, amount, token, px.get(), false).unwrap_or(0);
                        if token == 1 || self.tokens[token].name == "HYPE" {
                            x
                        } else {
                            x.min(10_000_000_000_000_000)
                        }
                    }
                }
            };
            total += Wei(v);
        }
        total.0
    }
}

}

#[inline(never)]
pub fn other_get(sc: &SpotClearinghouse, user: &[u8; 20]) -> u64 {
    sc.user_states.get(user).map_or(7, |s| s.rest[1])
}

#[inline(never)]
pub fn other_sum_a(m: &BTreeMap<usize, TokenBalance>) -> u64 {
    m.iter().fold(0, |a, (k, v)| a ^ (*k as u64) ^ v.hold_wei.0)
}

#[inline(never)]
pub fn other_sum_b(m: &BTreeMap<usize, TokenBalance>) -> u64 {
    m.iter().map(|(k, v)| (*k as u64).wrapping_mul(v.entry_ntl)).max().unwrap_or(3)
}

#[inline(never)]
pub fn other_sum_c(m: &BTreeMap<usize, TokenBalance>) -> usize {
    m.iter().filter(|(_, v)| v.total_wei.0 > 5).count()
}

fn main() {
    black_box(other_sum_a as fn(&BTreeMap<usize, TokenBalance>) -> u64);
    black_box(other_sum_b as fn(&BTreeMap<usize, TokenBalance>) -> u64);
    black_box(other_sum_c as fn(&BTreeMap<usize, TokenBalance>) -> usize);
    black_box(other_get as fn(&SpotClearinghouse, &[u8; 20]) -> u64);
    black_box(SpotClearinghouse::spot_value as fn(&SpotClearinghouse, &[u8; 20], &mut dyn PriceOps) -> u64);
}
