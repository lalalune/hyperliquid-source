//! RE-012 #3927. Concrete collection types from the outer fold comparison.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../RE-012-i3927-gossip-signer-set-fold-543d120/harness/base/src/lib.rs"]
mod types;
use std::collections::BTreeSet;
pub use types::{Address, Checkpoint, L1Map, Owned};

/// The projector is supplied by the caller. No validator state is required.
pub type Context = fn(&Checkpoint, u8) -> L1Map<Address, u64>;

#[inline(never)]
pub fn weights(checkpoint: &Checkpoint, chain: u8, ctx: &Context) -> L1Map<Address, u64> {
    ctx(checkpoint, chain)
}

#[inline(never)]
pub fn extend_set(iter: Owned<Address, u64>, set: &mut &mut BTreeSet<Address>) {
    set.extend(iter.map(|(key, _)| key));
}
