//! Address and hybrid map of base/src, as far as this packet needs them. MIT.
pub mod l1_map;
pub use l1_map::L1Map;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Address(pub [u8; 20]);
