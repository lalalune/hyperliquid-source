//! Notional amounts and the pair of daily volumes.
use super::add_checked;
use std::ops::{Add, AddAssign};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ntl(pub u64);

impl Add for Ntl {
    type Output = Self;
    #[inline]
    #[track_caller]
    fn add(self, b: Self) -> Self {
        Ntl(add_checked(self.0, b.0))
    }
}

macro_rules! add_assign {
    ($t:ident) => {
        impl AddAssign for $t {
            #[inline]
            fn add_assign(&mut self, b: Self) {
                *self = *self + b;
            }
        }
    };
}

add_assign!(Ntl);
