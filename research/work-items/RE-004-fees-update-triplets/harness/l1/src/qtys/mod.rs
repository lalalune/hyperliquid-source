//! Checked quantities that saturate and report.
pub mod impl_ntl;

use base::overflow_event;
use std::iter::Sum;
use std::ops::Add;
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

#[inline]
#[track_caller]
pub fn add_checked(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(x) => x,
        None => {
            overflow_event(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

impl Add for Wei {
    type Output = Self;
    #[inline]
    #[track_caller]
    fn add(self, b: Self) -> Self {
        Wei(add_checked(self.0, b.0))
    }
}

macro_rules! sums {
    ($t:ident) => {
        impl Sum for $t {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold($t(0), |a, b| b + a)
            }
        }
    };
}

sums!(Wei);
