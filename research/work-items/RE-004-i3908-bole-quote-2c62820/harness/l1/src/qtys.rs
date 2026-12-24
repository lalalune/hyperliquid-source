//! Quantity additions that alert on overflow and saturate (l1/src/qtys).
use base::overflow_event;
use std::panic::Location;

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Wei(pub u64);

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Carried(pub u64);

macro_rules! saturating_add {
    ($t:ident) => {
        impl std::ops::Add for $t {
            type Output = Self;
            fn add(self, rhs: Self) -> Self {
                match self.0.checked_add(rhs.0) {
                    Some(v) => Self(v),
                    None => {
                        overflow_event(0, Location::caller());
                        Self(self.0.saturating_add(rhs.0))
                    }
                }
            }
        }
    };
}

saturating_add!(Wei);
saturating_add!(Carried);
