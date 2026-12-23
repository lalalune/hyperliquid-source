#![forbid(unsafe_code)]
//! Checked quantities (node 115 file l1/src/qtys/mod.rs) whose overflow alerts, then saturates.
//!
//! Node 115 reports the signed-size add-assign alert at l1/src/qtys/mod.rs:832:1, the signed-size
//! Add and Sub alerts at l1/src/qtys/impl_sz.rs:39:1 and the checked u64 -> i64 conversion at
//! mod.rs:848:1, all column 1 (macro invocations). The invocations sit on those lines; the other
//! lines of both files are not recovered.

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

#[derive(Clone, Copy, Default, PartialEq)]
pub struct SignedSz(pub i64);

macro_rules! signed_from_unsigned {
    ($u:ident, $s:ident) => {
        impl $u {
            pub fn signed(self) -> $s {
                $s(i64::try_from(self.0).unwrap())
            }
        }
    };
}

macro_rules! checked_signed_ops {
    ($t:ident) => {
        impl $t {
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
        }
    };
}

macro_rules! checked_add_sub {
    ($t:ident) => {
        impl Add for $t {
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

        impl Sub for $t {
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
    };
}

mod impl_sz;

impl SignedSz {
    pub fn abs(self) -> Sz {
        Sz(self.0.unsigned_abs())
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

























































































































































































































































































































































































































































































































































































































































































































































checked_signed_ops!(SignedSz);















signed_from_unsigned!(Sz, SignedSz);
