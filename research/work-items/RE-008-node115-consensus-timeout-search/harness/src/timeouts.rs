//! Timeouts of a round. Sizes and offsets are read from the node; the names are inferred.
use base::l1_map::L1Map;
use std::collections::BTreeSet;

pub type Address = [u8; 20];
pub type Vote = [u64; 9];

/// Signed timeout of one validator: 224 bytes, the signer is at +0x80.
#[repr(C)]
pub struct Timeout {
    signers: L1Map<Address, Vote>,
    body: [u64; 12],
    user: Address,
    tail: [u32; 19],
}

/// The timeouts of the validators in a set (0x2351d60). The search for the next one is 0x294bd80.
#[inline(never)]
pub fn of_members(timeouts: L1Map<Address, Timeout>, members: &BTreeSet<Address>) -> Vec<Timeout> {
    timeouts.into_iter().map(|(_, timeout)| timeout).filter(|timeout| members.contains(&timeout.user)).collect()
}

/// Not compared: second users of the two tree iterators, which keep their steps out of line.
#[inline(never)]
pub fn visit_votes(votes: L1Map<Address, Vote>) {
    for row in votes {
        std::hint::black_box(row);
    }
}

#[inline(never)]
pub fn visit_rows(rows: L1Map<Address, Timeout>) {
    for row in rows {
        std::hint::black_box(row);
    }
}
