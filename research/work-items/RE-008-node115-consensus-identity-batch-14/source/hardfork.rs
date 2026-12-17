//! Upstream crate: hardfork and round values shared by the node #115 consensus
//! types, and one other user of the address sort.
use std::fmt;

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Round(pub u64);

impl fmt::Display for Round {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hardfork {
    pub version: u64,
    pub round: Round,
}

impl fmt::Debug for Hardfork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {})", self.version, self.round)
    }
}

/// Sorting addresses upstream makes this crate own `driftsort_main`, which the
/// consensus crate then reaches through the GOT, as at 0x5349447 in the node.
pub fn sort_addresses(addresses: &mut Vec<[u8; 20]>) {
    addresses.sort();
}
