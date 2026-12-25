#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        SmallMap::Small(VecDeque::new())
    }
}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct Wei(pub u64);

impl std::ops::SubAssign for Wei {
    #[inline]
    #[track_caller]
    fn sub_assign(&mut self, rhs: Wei) {
        self.0 = match self.0.checked_sub(rhs.0) {
            Some(v) => v,
            None => {
                ext::report(false);
                0
            }
        };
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

pub struct BalanceEntry<'a> {
    map: &'a mut SmallMap<usize, TokenBalance>,
    key: usize,
    slot: [u64; 4],
}

#[inline(never)]
fn balance_entry(map: &mut SmallMap<usize, TokenBalance>, key: usize) -> BalanceEntry<'_> {
    black_box(BalanceEntry { map, key, slot: [0; 4] })
}

impl<'a> BalanceEntry<'a> {
    #[inline(never)]
    fn or_default(self) -> &'a mut TokenBalance {
        let e = black_box(self);
        let (map, key) = (e.map, e.key);
        // L1Map entry semantics: a tree below 32 rows demotes to the ring,
        // and a ring miss at 64 rows promotes to the tree.
        if matches!(&*map, SmallMap::Large(t) if t.len() < 32) {
            if let SmallMap::Large(t) =
                std::mem::replace(map, SmallMap::Small(VecDeque::new()))
            {
                *map = SmallMap::Small(t.into_iter().collect());
            }
        }
        if matches!(&*map, SmallMap::Small(r)
            if r.len() >= 64 && r.binary_search_by_key(&key, |row| row.0).is_err())
        {
            if let SmallMap::Small(r) =
                std::mem::replace(map, SmallMap::Large(BTreeMap::new()))
            {
                *map = SmallMap::Large(r.into_iter().collect());
            }
        }
        match map {
            SmallMap::Small(r) => match r.binary_search_by_key(&key, |row| row.0) {
                Ok(idx) => &mut r[idx].1,
                Err(idx) => {
                    r.insert(idx, (key, TokenBalance::default()));
                    &mut r[idx].1
                }
            },
            SmallMap::Large(t) => t.entry(key).or_default(),
        }
    }
}

pub struct Tracker {
    pub v: Vec<u64>,
}

impl Tracker {
    #[inline(never)]
    fn touch(&mut self, user: &[u8; 20], token: usize) {
        black_box((&mut self.v, user, token));
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x10],
    pub meta: ext::Meta,
    pub tokens: Vec<u64>,
    pub mid: [u8; 0x370 - 0x40],
    pub user_states: IndexMap<[u8; 20], SpotUserState>,
    pub mid2: [u8; 0x590 - 0x3b8],
    pub tracker: Tracker,
}

impl SpotClearinghouse {
    #[inline(never)]
    pub fn spot_hold_release(&mut self, user: &[u8; 20], spot: usize, is_buy: bool, sz: u64, px: u64) {
        let (token, Some(wei)) = ext::spot_token_wei(&self.meta, spot, !is_buy, sz, px) else {
            return;
        };
        let state = self.user_states.entry(*user).or_default();
        let bal = balance_entry(&mut state.balances, token).or_default();
        self.tracker.touch(user, token);
        bal.hold_wei -= Wei(wei);
    }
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
pub fn other_or_default(sc: &mut SpotClearinghouse, user: [u8; 20]) -> u64 {
    sc.user_states.entry(user).or_default().rest[3]
}

#[inline(never)]
pub fn other_or_default2(sc: &mut SpotClearinghouse, user: [u8; 20]) {
    sc.user_states.entry(user).or_default().rest[4] += 1;
}

fn main() {
    black_box(other_get as fn(&SpotClearinghouse, &[u8; 20]) -> u64);
    black_box(other_get_mut as fn(&mut SpotClearinghouse, &[u8; 20]) -> bool);
    black_box(other_contains as fn(&SpotClearinghouse, &[u8; 20]) -> bool);
    black_box(other_or_default as fn(&mut SpotClearinghouse, [u8; 20]) -> u64);
    black_box(other_or_default2 as fn(&mut SpotClearinghouse, [u8; 20]));
    black_box(SpotClearinghouse::spot_hold_release as fn(&mut SpotClearinghouse, &[u8; 20], usize, bool, u64, u64));
}
