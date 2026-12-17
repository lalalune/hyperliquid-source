#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct TokenBalance {
    pub total_wei: u64,
    pub hold_wei: u64,
    pub entry_ntl: u64,
}


impl TokenBalance {
    #[inline]
    fn can_hold(&self, wei: u64) -> bool {
        self.hold_wei.checked_add(wei).map(|sum| sum <= self.total_wei).unwrap_or(false)
    }
}

#[repr(C)]
pub struct SpotUserState {
    pub balances: SmallMap<usize, TokenBalance>,
    pub rest: [u64; 6],
}

pub struct BalanceEntry<'a> {
    map: &'a mut SmallMap<usize, TokenBalance>,
    key: usize,
    slot: [u64; 12],
}

#[inline(never)]
fn balance_entry(map: &mut SmallMap<usize, TokenBalance>, key: usize) -> BalanceEntry<'_> {
    black_box(BalanceEntry { map, key, slot: [0; 12] })
}

impl<'a> BalanceEntry<'a> {
    #[inline(never)]
    fn or_default(self) -> &'a mut TokenBalance {
        let e = black_box(self);
        match e.map {
            SmallMap::Small(r) => &mut r.front_mut().unwrap().1,
            SmallMap::Large(t) => t.entry(e.key).or_default(),
        }
    }
}

#[repr(u16)]
pub enum SpotError {
    Msg(String) = 0,
    Bytes(Vec<u8>) = 1,
    Pair(String, String) = 2,
    Nested(Vec<String>) = 3,
    Boxed(Box<SpotError>) = 4,
    InvalidToken = 0xfa,
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x28],
    pub tokens: Vec<u64>,
    pub mid: [u8; 0x370 - 0x40],
    pub user_states: IndexMap<[u8; 20], SpotUserState>,
}

impl SpotClearinghouse {
    #[inline]
    fn token(&self, token: usize) -> Result<&u64, SpotError> {
        match self.tokens.get(token) {
            Some(t) => Ok(t),
            None => Err(SpotError::InvalidToken),
        }
    }

}

#[inline(never)]
pub fn spot_hold_raise(sc: &mut SpotClearinghouse, user: [u8; 20], token: usize, wei: u64) -> bool {
    if sc.token(token).is_err() {
        return false;
    }
    if wei == 0 {
        return true;
    }
    let mut occupied = match sc.user_states.entry(user) {
        indexmap::map::Entry::Occupied(e) => e,
        indexmap::map::Entry::Vacant(_) => return false,
    };
    let state = occupied.get_mut();
    let bal = balance_entry(&mut state.balances, token).or_default();
    bal.try_hold(wei)
}


#[inline(never)]
pub fn other_get(sc: &SpotClearinghouse, user: &[u8; 20]) -> u64 {
    sc.user_states.get(user).map_or(7, |s| s.rest[1])
}

#[inline(never)]
pub fn other_get_mut(sc: &mut SpotClearinghouse, user: &[u8; 20]) -> bool {
    sc.user_states.get_mut(user).map(|s| s.rest[2] += 1).is_some()
}

#[inline(never)]
pub fn other_contains(sc: &SpotClearinghouse, user: &[u8; 20]) -> bool {
    sc.user_states.contains_key(user)
}

#[inline(never)]
pub fn other_err(e: SpotError) -> u64 {
    black_box(&e);
    7
}

impl TokenBalance {
    #[inline]
    fn try_hold(&mut self, wei: u64) -> bool {
        let fits = self.hold_wei.checked_add(wei).map(|sum| sum <= self.total_wei).unwrap_or(false);
        if fits {
            self.hold_wei += wei;
        }
        fits
    }
}

fn main() {
    black_box(other_get as fn(&SpotClearinghouse, &[u8; 20]) -> u64);
    black_box(other_get_mut as fn(&mut SpotClearinghouse, &[u8; 20]) -> bool);
    black_box(other_contains as fn(&SpotClearinghouse, &[u8; 20]) -> bool);
    black_box(spot_hold_raise as fn(&mut SpotClearinghouse, [u8; 20], usize, u64) -> bool);
}
