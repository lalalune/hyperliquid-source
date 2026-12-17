//! Amounts that saturate and report it.
use book::event;
use std::ops::{Add, Sub};
use std::panic::Location;

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Signed(pub i64);

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Amount(pub u64);

macro_rules! add {
    ($($kind:ident)*) => {$(
        impl Add for $kind {
            type Output = Self;

            #[inline(always)]
            fn add(self, other: Self) -> Self {
                match self.0.checked_add(other.0) {
                    Some(value) => $kind(value),
                    None => {
                        event(0, Location::caller());
                        $kind(self.0.saturating_add(other.0))
                    }
                }
            }
        }
    )*};
}
add!(Signed Amount);

impl Sub for Signed {
    type Output = Self;

    #[inline(always)]
    fn sub(self, other: Self) -> Self {
        match self.0.checked_sub(other.0) {
            Some(value) => Signed(value),
            None => {
                event(0, Location::caller());
                Signed(self.0.saturating_sub(other.0))
            }
        }
    }
}

impl Amount {
    #[inline(always)]
    pub fn signed(self) -> Signed {
        Signed(i64::try_from(self.0).unwrap())
    }
}
