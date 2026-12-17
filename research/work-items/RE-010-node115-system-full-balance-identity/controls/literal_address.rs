#![forbid(unsafe_code)]
#![allow(dead_code)]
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
    pub fn get_balance(&self, token: usize) -> Option<&TokenBalance> {
        self.balances.get(&token)
    }
    #[inline]
    pub fn has_full(&self, token: usize) -> bool {
        self.balances.get(&token).is_some_and(|b| b.total_wei == u64::MAX && b.hold_wei == 0)
    }
    pub fn entry_ntl(&self, token: usize) -> u64 {
        self.balances.get(&token).map_or(0, |b| b.entry_ntl)
    }
}

static DEFAULT_STATE: LazyLock<SpotUserState> = LazyLock::new(SpotUserState::default);

impl SpotClearinghouse {
    #[inline]
    fn user_state_v(&self, user: User) -> &SpotUserState {
        self.user_states.get(&user).unwrap_or(&DEFAULT_STATE)
    }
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
    [0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]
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
