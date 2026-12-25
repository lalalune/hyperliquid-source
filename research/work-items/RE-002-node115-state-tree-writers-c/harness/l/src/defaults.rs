//! The skip test of defaulted fields. rustc places a generic function in the unit of its module, so where this one is
//! declared decides whether it shares a unit with the ordered map (copies A and B of the node) or not (copy C).
#[cfg(not(pads))] pub use crate::l1_map::is_default;
#[cfg(pads)] pub fn is_default<T: Default + PartialEq>(value: &T) -> bool { *value == T::default() }
