#![forbid(unsafe_code)]
//! Checked quantities whose overflow alerts, then saturates.

use std::hint::black_box;
use std::ops::{Add, AddAssign};
use std::panic::Location;

/// Exported (GOT-called) boundary for the arithmetic alert sink `0x4524e40`.
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

#[derive(Clone, Copy, Default)]
pub struct Amount(pub u64);

impl AddAssign for Amount {
    #[track_caller]
    fn add_assign(&mut self, rhs: Self) {
        self.0 = match self.0.checked_add(rhs.0) {
            Some(value) => value,
            None => {
                quantity_alert(0, Location::caller());
                self.0.saturating_add(rhs.0)
            }
        };
    }
}

impl Add for Amount {
    type Output = Self;
    #[track_caller]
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

#[derive(Clone, Copy, Default)]
pub struct SignedNtl(pub i64);

impl Add for SignedNtl {
    type Output = Self;
    #[track_caller]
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
