//! Logical selected node115 peer-map lookup and listener IPv4 admission.
#![no_std]
extern crate alloc;
use alloc::collections::BTreeMap;

pub type PeerId = [u8; 20];
pub type Ipv4 = [u8; 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The listener's exact 127.0.0.1 branch bypasses the lookup.
    Loopback,
    Matched,
    Missing,
    Mismatched,
}

/// The supplied map is the logical projection of the owner protected by the
/// native reader lock; its population, freshness and identity origin are not
/// established by this operation. Native allocator and concurrency effects are
/// excluded. The exact loopback branch precedes every lookup.
pub fn admit(entries: &BTreeMap<PeerId, Ipv4>, identity: &PeerId, observed: Ipv4) -> Admission {
    if observed == [127, 0, 0, 1] {
        return Admission::Loopback;
    }
    classify(entries.get(identity), observed)
}

fn classify(expected: Option<&Ipv4>, observed: Ipv4) -> Admission {
    match expected {
        None => Admission::Missing,
        Some(expected) if *expected == observed => Admission::Matched,
        Some(_) => Admission::Mismatched,
    }
}

/// The selected native producer uses a low presence byte followed by the
/// little-endian IPv4 DWORD. Payload bits for an absent result are inactive.
pub fn packed_present(ip: Ipv4) -> u64 {
    (u64::from(u32::from_le_bytes(ip)) << 8) | 1
}

/// A 24-byte slot of the ring representation, ordered by identity alone.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAddress {
    pub identity: PeerId,
    pub address: Ipv4,
}

/// Logical index on hit or insertion index on miss in a sorted owner ring.
/// The split may fall immediately before the requested identity.
pub fn ring_search(
    entries: &alloc::collections::VecDeque<PeerAddress>,
    identity: &PeerId,
) -> Result<usize, usize> {
    entries.binary_search_by(|entry| entry.identity.cmp(identity))
}

/// Apply the listener gate directly to the owner's sorted, unique ring.
/// Only a successful search supplies a logical index for the address load.
pub fn admit_ring(
    entries: &alloc::collections::VecDeque<PeerAddress>,
    identity: &PeerId,
    observed: Ipv4,
) -> Admission {
    if observed == [127, 0, 0, 1] {
        return Admission::Loopback;
    }
    let expected = ring_search(entries, identity)
        .ok()
        .and_then(|index| entries.get(index))
        .map(|entry| &entry.address);
    classify(expected, observed)
}
