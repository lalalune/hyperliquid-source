// SPDX-License-Identifier: MIT
//! Offline specialization of src/net-utils/src/tcp/peer_response.rs for node #115.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator;
#[cfg(not(test))]
use std::hint::black_box;
use std::sync::Arc;
use tiny_keccak::{Hasher, Keccak};
use types::*;
type Entry = (Signed, Vec<Arc<Vec<u8>>>);
#[repr(C)]
pub struct Request {
    want: Hash,
    floor: u64,
}
#[repr(u64)]
pub enum Work<'a> {
    Payload(&'a Signed),
    Other(&'a [u8]),
}
#[inline(never)]
pub fn identify(work: &Work) -> Hash {
    let Work::Payload(p) = work else { panic!() };
    // Only a synthetic label supplied by the test fixture. The real
    // payload identifier is a separate call outside this comparison.
    #[cfg(test)]
    CALLS.with(|n| n.set(n.get() + 1));
    [p.block.proposer.0[0]; 32]
}
impl LinkedPayload for Signed {
    fn tx_hashes(&self) -> &[Hash] {
        &self.block.parents
    }
    fn link(&self) -> &Hash {
        match &self.block.justification {
            Justification::Quorum(q) => &q.hash.0,
            Justification::Timeout(t) => &t.qc.as_ref().unwrap_or(&t.tc.qc).hash.0,
        }
    }
    fn round(&self) -> u64 {
        match &self.block.justification {
            Justification::Quorum(q) => q.round,
            Justification::Timeout(t) => t.tc.round,
        }
    }
}
#[inline(never)]
pub fn convert(
    entries: Vec<Entry>,
    request: &Request,
) -> Option<Vec<VerifiedPayload<Signed, Vec<u8>>>> {
    if entries.is_empty() || entries.len() > MAX_PEER_PAYLOADS {
        return None;
    }
    let floor = request.floor;
    let mut out = Vec::new();
    let mut want = request.want;
    for (index, (payload, txs)) in entries.into_iter().enumerate() {
        let digest = identify(&Work::Payload(&payload));
        if digest != want {
            return None;
        }
        let hashes = payload.tx_hashes();
        if index > 0 && payload.round().saturating_add(1) <= floor {
            return None;
        }
        if txs.len() != hashes.len() {
            return None;
        }
        if hashes
            .iter()
            .zip(&txs)
            .any(|(expected, tx)| keccak256((**tx).as_ref()) != *expected)
        {
            return None;
        }
        let txs = hashes.iter().copied().zip(txs).collect();
        want = *payload.link();
        out.push(VerifiedPayload {
            payload,
            hash: digest,
            txs,
        });
    }
    Some(out)
}
#[cfg(not(test))]
fn main() {
    black_box(identify as *const ());
    black_box(convert as *const ());
}
const _: () = {
    assert!(size_of::<Signed>() == 376);
    assert!(size_of::<Entry>() == 400);
    assert!(size_of::<VerifiedPayload<Signed, Vec<u8>>>() == 432);
};

pub const MAX_PEER_PAYLOADS: usize = 300;

/// What the conversion reads from a payload.
pub trait LinkedPayload {
    /// The transaction hashes, the `Vec<[u8; 32]>` at payload +0x00.
    fn tx_hashes(&self) -> &[Hash];
    /// The hash the next entry must have: payload +0x68, +0x60 or +0xf0 by
    /// variant (0x4fae71e..0x4fae76b).
    fn link(&self) -> &Hash;
    /// The round checked against the floor: payload +0x50 or +0xa0 by
    /// variant (0x4fae4f4..0x4fae514).
    fn round(&self) -> u64;
}

/// Keccak-256 with the original padding: rate 0x88 and pad byte 1, set at
/// 0x4fae5f8..0x4fae604 before the absorb 0x5cda910.
pub fn keccak256(data: &[u8]) -> Hash {
    let mut out = [0; 32];
    let mut keccak = Keccak::v256();
    keccak.update(data);
    keccak.finalize(&mut out);
    out
}

#[cfg(test)]
thread_local! {static CALLS:std::cell::Cell<usize>=const {std::cell::Cell::new(0)};}
#[cfg(test)]
mod tests;
