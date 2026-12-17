
use book::event;
use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::panic::Location;

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Signed(pub i64);

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Amount(pub u64);

impl Add for Signed {
    type Output = Self;
    #[inline(always)]
    fn add(self, other: Self) -> Self {
        match self.0.checked_add(other.0) {
            Some(value) => Signed(value),
            None => {
                event(0, Location::caller());
                Signed(self.0.saturating_add(other.0))
            }
        }
    }
}

impl AddAssign for Signed {
    #[inline(always)]
    fn add_assign(&mut self, other: Self) {
        match self.0.checked_add(other.0) {
            Some(value) => self.0 = value,
            None => {
                event(0, Location::caller());
                self.0 = self.0.saturating_add(other.0);
            }
        }
    }
}

impl Add for Amount {
    type Output = Self;
    #[inline(always)]
    fn add(self, other: Self) -> Self {
        match self.0.checked_add(other.0) {
            Some(value) => Amount(value),
            None => {
                event(0, Location::caller());
                Amount(self.0.saturating_add(other.0))
            }
        }
    }
}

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

impl SubAssign for Signed {
    #[inline(always)]
    fn sub_assign(&mut self, other: Self) {
        match self.0.checked_sub(other.0) {
            Some(value) => self.0 = value,
            None => {
                event(0, Location::caller());
                self.0 = self.0.saturating_sub(other.0);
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
