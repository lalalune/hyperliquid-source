#![forbid(unsafe_code)]
#![allow(dead_code)]
//! l1-shared: base-token entry notional read for one user (Location l1/src/spot_meta.rs:590:25).
//!
//! Target 0x3c118e0..0x3c11a62 (386 B), reached only through GOT slot 0x64e5b68 (6 indirect call sites).
//! Layout facts come from the target body: SpotMeta at +0x10 with spot_infos (32 B rows, base token first),
//! IndexMap<[u8; 20], SpotUserState> at +0x370, a LazyLock<SpotUserState> default (80 B value, Once state
//! at +0x50), the dual VecDeque/BTreeMap token map, and a 24-byte balance whose +0x10 word is returned.
//! Field and method names are placeholders inferred from those offsets.
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

pub type User = [u8; 20];

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for Map<K, V> {
    fn default() -> Self {
        Map::Small(VecDeque::new())
    }
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| v.get(i))
                .map(|(_, val)| val),
            Self::Large(m) => m.get(key),
        }
    }
}

#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct TokenBalance {
    pub total_wei: u64,
    pub hold_wei: u64,
    pub entry_ntl: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct SpotUserState {
    pub balances: Map<usize, TokenBalance>,
    pub rest: [u64; 6],
}

#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,
}

impl SpotMeta {
    #[inline]
    pub fn base_token(&self, spot: usize) -> usize {
        self.spot_infos[spot].tokens[0]
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u64; 2],
    pub meta: SpotMeta,
    pub mid: [u8; 0x370 - 0x28],
    pub user_states: IndexMap<User, SpotUserState>,
}


impl SpotUserState {
    #[inline]
    pub fn entry_ntl(&self, token: usize) -> u64 {
        self.balances.get(&token).map_or(0, |b| b.entry_ntl)
    }
}

static DEFAULT_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);

impl SpotClearinghouse {
    #[inline]
    fn user_state(&self, user: &User) -> &SpotUserState {
        self.user_states.get(user).unwrap_or(&DEFAULT_STATE)
    }

    /// Target 0x3c118e0 (386 B).
    #[inline(never)]
    pub fn base_entry_ntl_3c118e0(&self, spot: usize, user: &User) -> Option<u64> {
        let token = self.meta.base_token(spot);
        Some(self.user_state(user).entry_ntl(token))
    }
}

pub fn anchor_all() {
    black_box(SpotClearinghouse::base_entry_ntl_3c118e0 as fn(&SpotClearinghouse, usize, &User) -> Option<u64>);
}
