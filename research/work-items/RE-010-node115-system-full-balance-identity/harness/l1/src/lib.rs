#![forbid(unsafe_code)]
#![allow(dead_code)]
//! l1-shared: spot token system-address balance test (no panic Location of its own).
//!
//! Target 0x3c0bdb0..0x3c0bf39 (393 B), one direct caller at 0x469f948. It forms the 20-byte address
//! 0x32, eleven zero bytes, token.to_be_bytes(); resolves that user SpotUserState (LazyLock default when absent)
//! and returns whether the balance for the same token has total == u64::MAX and hold == 0.
//! The harness also keeps base_entry_ntl_3c118e0 (packet RE-010-node115-base-entry-ntl-identity), so the
//! LazyLock default has two users as in the target. Names are placeholders inferred from offsets.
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
    pub fn balance(&self, token: usize) -> TokenBalance {
        self.balances.get(&token).copied().unwrap_or_default()
    }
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

pub fn system_user(token: u64) -> User {
    let b = token.to_be_bytes();
    let mut a = [0u8; 20];
    a[0] = 0x32;
    for i in 0..8 {
        a[12 + i] = b[i];
    }
    a
}

/// Target 0x3c0bdb0 (393 B).
#[inline(never)]
pub fn sys_full_3c0bdb0(token: u64, sch: &SpotClearinghouse) -> bool {
    let state = sch.user_state(&system_user(token));
    let b = state.balance(token as usize);
    (!b.total_wei | b.hold_wei) == 0
}

pub fn anchor_all() {
    black_box(sys_full_3c0bdb0 as fn(u64, &SpotClearinghouse) -> bool);
    black_box(SpotClearinghouse::base_entry_ntl_3c118e0 as fn(&SpotClearinghouse, usize, &User) -> Option<u64>);
}
