#![forbid(unsafe_code)]
#[path = "../../../../../src/node115-abci/src/state/expected.rs"]
mod expected;
use expected::*;
use std::fmt::Display;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep each complete Display method addressable through its vtable.
    let values: &[&dyn Display] = &[
        &AbciDigest,
        &AbciStateDe,
        &ColdHardQuorumPolicy,
        &ColdQuorumL1Hash,
        &HardforkHashTracker,
        &HashHardQuorum,
        &HashSignatureTracker,
        &L1TxHash,
        &LtHash,
        &LtHashes,
        &NoopHardQuorumPolicy,
        &QuorumStatus,
        &VoteAbciDigestAction,
        &VoteL1HashAction,
    ];
    std::hint::black_box(values);
}
