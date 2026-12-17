#![forbid(unsafe_code)]
//! Spot ledger and balances.

use indexmap::IndexMap;

use crate::smallmap::SmallMap;

pub type User = [u8; 20];

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Balance {
    pub total: u64, // +0x00
    pub hold: u64,  // +0x08
    pub third: u64, // +0x10
}

impl Balance {
    pub fn available(&self) -> u64 {
        self.total.saturating_sub(self.hold)
    }
}

#[repr(C)]
pub struct Balances {
    pub(crate) tokens: SmallMap<Balance>,
    pub(crate) others: SmallMap<[u64; 4]>,
    pub words: [u64; 2],
}

impl Default for Balances {
    fn default() -> Self {
        Self { tokens: SmallMap::Deque(Default::default()), others: SmallMap::Deque(Default::default()), words: [0; 2] }
    }
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[usize; 4]>, // +0x00
}

#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub meta: SpotMeta, // +0x10
    pub pad28: [u64; 105],
    pub balances: BalanceMap, // +0x370
}

pub struct BalanceMap(pub IndexMap<User, Balances>);

impl BalanceMap {
    /// Boundary for `0x4716cc0` (body not claimed here).
    #[inline(never)]
    pub(crate) fn get(&self, user: &User) -> Option<&Balances> {
        self.0.get(user)
    }
}
