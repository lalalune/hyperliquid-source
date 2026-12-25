//! The key type in a crate of its own: the node calls the stable sort's `driftsort_main` for this key through a slot,
//! as an instance that another crate provides.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
/// Provides the shared instance of the sort.
#[inline(never)]
pub fn sort_keys(v: &mut [Address]) { v.sort() }
