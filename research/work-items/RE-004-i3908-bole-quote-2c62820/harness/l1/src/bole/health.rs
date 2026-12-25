use base::{Meta, Pools, Refusal, Reserve, UserBole};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Health {
    pub used: u64,
    pub w8: u64,
    pub margin: u64,
    pub relaxed: u64,
    pub liquidation: u64,
}

/// Direct callee 0x2bbd0b0, body not modelled.
#[inline(never)]
pub(crate) fn health(bole: &UserBole, pools: &Pools<'_>, meta: &Meta, exclude: Option<u64>) -> Result<Health, ()> {
    black_box((bole, pools, meta, exclude));
    black_box(Err(()))
}

/// Direct callee 0x2bbf970, body not modelled.
#[inline(never)]
pub(crate) fn apply(
    reserve: Reserve,
    is_borrow: bool,
    decrease: bool,
    exact: bool,
    amount: &mut u64,
    shares: &mut u64,
) -> Result<Reserve, Refusal> {
    black_box((&reserve, is_borrow, decrease, exact, &amount, &shares));
    black_box(Err(Refusal::Conversion))
}

pub fn other_users(r: Reserve, a: &mut u64, s: &mut u64, b: &UserBole, p: &Pools<'_>, m: &Meta) {
    black_box(apply(r, true, true, true, a, s).is_ok());
    black_box(health(b, p, m, Some(7)).is_ok());
}
