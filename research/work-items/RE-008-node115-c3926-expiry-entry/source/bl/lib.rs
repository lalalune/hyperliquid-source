//! Stand-ins for the parts of the base crate that the loop uses. MIT.
pub mod l1_map;
/// A 20-byte address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
