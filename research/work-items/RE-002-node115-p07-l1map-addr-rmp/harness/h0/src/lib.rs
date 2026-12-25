//! L1Map<address, UnvalidatedCollection> and thirteen other address-keyed maps in one shard (MIT).
use p19_lib::*;
use serde::Serialize;
use std::collections::BTreeSet;

/// Asset index, as in RE-005-i3912-asset-set-rmp.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Asset(pub u32);

/// Newtype written with the 21-byte name UnvalidatedCollection (checked at 0x935e60 in node 115).
#[derive(Serialize)]
pub struct UnvalidatedCollection(pub BTreeSet<Asset>);

#[inline(never)]
pub fn run() {
    go!((Addr, UnvalidatedCollection) (Addr, St) (Addr, W12b) (Addr, W16b) (Addr, W4b) (Addr, W2b) (Addr, W3b) (Addr, W11b) (Addr, W20b) (Addr, W27b) (Addr, W5b) (Addr, W6b) (Addr, W8b) (Addr, W9b));
}
