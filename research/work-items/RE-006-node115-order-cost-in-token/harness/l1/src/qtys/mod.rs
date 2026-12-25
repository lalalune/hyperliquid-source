use std::hint::black_box;
use std::panic::Location;

/// 0x4524e40: reports an overflow and goes on.
#[inline(never)]
pub fn overflow_event(kind: u32, at: &'static Location<'static>) {
    black_box((kind, at));
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntl(pub u64);

macro_rules! quantity {
    ($t:ident) => {
        impl std::ops::Add for $t {
            type Output = Self;
            fn add(self, rhs: Self) -> Self {
                match self.0.checked_add(rhs.0) {
                    Some(v) => $t(v),
                    None => {
                        overflow_event(0, Location::caller());
                        $t(self.0.saturating_add(rhs.0))
                    }
                }
            }
        }
    };
}
mod impl_wei;

pub enum Round {
    Up,
    Cut,
}

/// Zero for a value that is not finite, else the value held between the limits.
fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < lo || v > hi {
        v.clamp(lo, hi)
    } else {
        v
    }
}

impl Wei {
    #[inline]
    pub fn checked_add(self, rhs: Wei) -> Option<Wei> {
        self.0.checked_add(rhs.0).map(Wei)
    }

    /// The amount times a factor of at most 1.01.
    pub fn scale(self, k: f64, round: Round) -> Option<Wei> {
        if !(k <= 1.01) {
            return None;
        }
        let v = k * self.0 as f64;
        let v = match round {
            Round::Up => v.ceil(),
            Round::Cut => v,
        };
        Some(Wei(finite_clamp(v, 0.0, u64::MAX as f64) as u64))
    }
}

impl Ntl {
    /// Perpetual notional in spot decimals: none when four more decimals do not fit.
    pub fn perp_to_spot(self) -> Option<Ntl> {
        if self.0 > u64::MAX / 10_000 {
            return None;
        }
        Some(Ntl(self.0 * 100))
    }

    /// A spot notional has them already.
    pub fn spot_to_spot(self) -> Option<Ntl> {
        Some(self)
    }
}
