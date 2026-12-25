//! Sum of signed notional quantities, in a module of its own as in the node's `l1/src/qtys/impl_ntl.rs`.
use super::{quantity_alert, SignedNtl};
use std::ops::AddAssign;
use std::panic::Location;

impl AddAssign for SignedNtl {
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
