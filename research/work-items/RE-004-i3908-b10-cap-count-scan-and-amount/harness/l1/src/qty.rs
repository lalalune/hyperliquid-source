#![forbid(unsafe_code)]
//! Checked quantities whose overflow alerts, then saturates.

use std::hint::black_box;
use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::panic::Location;

/// Exported (GOT-called) boundary for the arithmetic alert sink `0x4524e40`.
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

/// Unsigned size.
#[derive(Clone, Copy)]
pub struct Sz(pub u64);

impl Sz {
    pub fn signed(self) -> SignedSz {
        SignedSz(i64::try_from(self.0).unwrap())
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
pub struct SignedSz(pub i64);

impl SignedSz {
    #[inline(always)]
    fn plus(self, rhs: Self) -> Self {
        match self.0.checked_add(rhs.0) {
            None => {
                quantity_alert(0, Location::caller());
                Self(self.0.saturating_add(rhs.0))
            }
            Some(value) => Self(value),
        }
    }

    pub fn abs(self) -> Sz {
        Sz(self.0.unsigned_abs())
    }
}

impl Add for SignedSz {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        match self.0.checked_add(rhs.0) {
            Some(value) => Self(value),
            None => {
                quantity_alert(0, Location::caller());
                Self(self.0.saturating_add(rhs.0))
            }
        }
    }
}

impl Sub for SignedSz {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        match self.0.checked_sub(rhs.0) {
            Some(value) => Self(value),
            None => {
                quantity_alert(0, Location::caller());
                Self(self.0.saturating_sub(rhs.0))
            }
        }
    }
}

impl AddAssign for SignedSz {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        *self = self.plus(rhs);
    }
}

impl SubAssign for SignedSz {
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}
