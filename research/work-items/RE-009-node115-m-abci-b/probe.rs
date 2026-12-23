#[path = "../../../src/node115-abci/src/state/expected.rs"]
mod expected;
use expected::*;
use std::fmt::Display;

#[no_mangle]
pub static DIAGNOSTICS: [&(dyn Display + Sync); 14] = [
    &AbciDigest, &AbciStateDe, &ColdHardQuorumPolicy, &ColdQuorumL1Hash,
    &HardforkHashTracker, &HashHardQuorum, &HashSignatureTracker, &L1TxHash,
    &LtHash, &LtHashes, &NoopHardQuorumPolicy, &QuorumStatus,
    &VoteAbciDigestAction, &VoteL1HashAction,
];

fn main() {
    std::hint::black_box(&DIAGNOSTICS);
}
