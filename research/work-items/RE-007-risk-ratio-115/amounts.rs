// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use std::panic::Location;

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ntl(pub i64);

impl std::ops::Sub for Ntl {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        match self.0.checked_sub(rhs.0) {
            Some(n) => Ntl(n),
            None => {
                // The existing test sink counts events and always returns.
                book::event(0, Location::caller());
                Ntl(self.0.saturating_sub(rhs.0))
            }
        }
    }
}
