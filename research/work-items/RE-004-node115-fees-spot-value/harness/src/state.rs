//! Spot state of one user.
use crate::map::Map;
use std::sync::LazyLock;

#[derive(Clone, Copy, Default)]
pub struct Balance {
    pub total: u64,
    pub hold: u64,
    pub entry: u64,
}

#[repr(C)]
#[derive(Default)]
pub struct SpotUser {
    pub balances: Map<usize, Balance>,
    rest: [u64; 6],
}

/// Read for a user without a state.
pub static EMPTY: LazyLock<SpotUser> = LazyLock::new(SpotUser::default);

impl SpotUser {
    pub fn held(&self) -> u64 {
        self.rest[0]
    }
}
