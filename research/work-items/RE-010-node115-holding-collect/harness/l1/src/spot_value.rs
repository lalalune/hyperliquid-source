#![forbid(unsafe_code)]
//! A user's amount of a spot pair's first token.

use std::hint::black_box;
use std::sync::LazyLock;

use indexmap::IndexMap;

use crate::smallmap::SmallMap;

pub type User = [u8; 20];

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Balance {
    pub words: [u64; 2],
    pub hold: u64, // +0x10
}

#[repr(C)]
pub struct Balances {
    pub tokens: SmallMap<Balance>,
    pub others: SmallMap<[u64; 4]>,
    pub words: [u64; 2],
}

impl Default for Balances {
    fn default() -> Self {
        Self { tokens: SmallMap::Deque(Default::default()), others: SmallMap::Deque(Default::default()), words: [0; 2] }
    }
}

static EMPTY: LazyLock<Balances> = LazyLock::new(|| black_box(Balances::default()));

#[repr(C)]
pub struct Ledger {
    pub pad00: [u64; 2],
    pub spot_infos: Vec<[u64; 4]>, // +0x10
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

/// Target `0x3c118e0` (386 B).
#[inline(never)]
pub fn held_3c118e0(ledger: &Ledger, spot: usize, user: &User) -> Option<u64> {
    let token = ledger.spot_infos[spot][0];
    let balances = ledger.balances.get(user).unwrap_or(&EMPTY);
    Some(balances.tokens.hold(token as usize))
}

#[inline(never)]
pub fn anchor() {
    black_box(held_3c118e0 as fn(&Ledger, usize, &User) -> Option<u64>);
}
