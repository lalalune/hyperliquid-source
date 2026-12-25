use std::num::NonZeroU64;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

/// A notional of at most 2^63 - 2.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntl(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sz(pub u64);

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
    /// The amount times a factor of at most 1.01, rounded up.
    pub fn scale_up(self, k: f64) -> Option<Wei> {
        if !(k <= 1.01) {
            return None;
        }
        Some(Wei(finite_clamp((k * self.0 as f64).ceil(), 0.0, u64::MAX as f64) as u64))
    }
}

impl Sz {
    pub fn ntl(self, px: u64) -> Option<Ntl> {
        px.checked_mul(self.0).and_then(Ntl::new)
    }
}

impl Ntl {
    pub fn new(v: u64) -> Option<Ntl> {
        if v <= i64::MAX as u64 - 1 { Some(Ntl(v)) } else { None }
    }

    /// A spot notional has the decimals of the spot side already.
    pub fn spot_to_spot(self) -> Option<Ntl> {
        Some(self)
    }
}
