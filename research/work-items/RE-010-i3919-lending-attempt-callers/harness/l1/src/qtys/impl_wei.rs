use base::{quantity_alert, Units};
use std::panic::Location;
#[rustfmt::skip]
macro_rules! wei { () => { impl Plus for Units { #[inline] fn plus(self, r: Self) -> Self { match self.0.checked_add(r.0) { Some(v) => Units(v), None => { quantity_alert(0, Location::caller()); Units(self.0.saturating_add(r.0)) } } } } } }

wei!();
/// Addition that reports an overflow at the line above and then saturates.
pub trait Plus {
    fn plus(self, r: Self) -> Self;
}
