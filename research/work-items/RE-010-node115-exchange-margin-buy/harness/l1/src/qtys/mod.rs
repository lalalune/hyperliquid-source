// SPDX-License-Identifier: MIT
//! Quantities that saturate and report (node files l1/src/qtys/*).
macro_rules! saturating {
    ($t:ident) => {
        impl std::ops::Add for $t {
            type Output = Self;
            fn add(self, rhs: Self) -> Self {
                match self.0.checked_add(rhs.0) {
                    Some(v) => Self(v),
                    None => {
                        base::overflow_event(0, std::panic::Location::caller());
                        Self(self.0.saturating_add(rhs.0))
                    }
                }
            }
        }
        impl std::ops::Sub for $t {
            type Output = Self;
            fn sub(self, rhs: Self) -> Self {
                match self.0.checked_sub(rhs.0) {
                    Some(v) => Self(v),
                    None => {
                        base::overflow_event(0, std::panic::Location::caller());
                        Self(self.0.saturating_sub(rhs.0))
                    }
                }
            }
        }
    };
}

mod impl_wei;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);
