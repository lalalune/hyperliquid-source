//! The members that `0x392b930` compares.

use std::collections::BTreeSet;

/// One row of 48 bytes. The comparison fixes the widths and the field order.
/// The field names are inferred, and which address is which is not known.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    pub power: u64,
    pub first_address: [u8; 20],
    pub second_address: [u8; 20],
}

/// Ordered rows. `0x392b930` is the equality of this set: lengths first, then
/// rows in order until one differs.
pub type Members = BTreeSet<Member>;
