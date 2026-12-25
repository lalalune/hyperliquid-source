//! The 20-byte user key, in its own crate as the node calls `grow_one` for it through the GOT.
#![forbid(unsafe_code)]
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    /// The 20 bytes, without a length.
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// A user of `Vec::push` for this element, so that its `grow_one` is compiled here.
pub fn note(list: &mut Vec<(Address, ())>, user: Address) {
    list.push((user, ()))
}
