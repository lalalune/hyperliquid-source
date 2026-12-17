//! Stands in for the order limits at 0x447fe90. Never compared.
use std::hint::black_box;

pub type User = [u8; 20];

pub enum Kind {
    Cross,
    Rest { reduce_only: bool, size: u64 },
}

#[allow(clippy::too_many_arguments)]
pub fn limits<S>(
    state: &S,
    asset: u64,
    user: &User,
    side: bool,
    limit: u64,
    kind: &Kind,
    rate: f64,
    balance: Option<i64>,
) -> (u64, u64) {
    inner(
        state as *const S as usize,
        asset,
        user,
        side,
        limit,
        kind,
        rate,
        balance,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn inner(
    state: usize,
    asset: u64,
    user: &User,
    side: bool,
    limit: u64,
    kind: &Kind,
    rate: f64,
    balance: Option<i64>,
) -> (u64, u64) {
    black_box((state, asset, user, side, limit, kind, rate, balance));
    (black_box(1), black_box(2))
}
