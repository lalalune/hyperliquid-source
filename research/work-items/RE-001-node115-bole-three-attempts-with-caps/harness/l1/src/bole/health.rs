use base::*;
use std::hint::black_box;

pub struct Health {
    pub used: u64,
    pub supplied: u64,
    pub margin: u64,
    pub relaxed: u64,
    pub liquidation: u64,
    pub plain: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Liquidatable,
    Relaxed,
    Margin,
    Healthy,
}

/// Stands in for 0x2bbc750 and its copy 0x5494720 (RE-004-bole-summary-115).
#[inline(never)]
pub(crate) fn health(user: &UserBole, reserves: &Reserves, meta: &Meta, skip: Option<u64>) -> Result<Health, MathError> {
    black_box((user, reserves, meta, skip));
    black_box(Err(MathError::Overflow))
}
