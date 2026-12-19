//! Block registration `0x2e1da10..0x2e1f73c` (`register_block`, node/src/consensus/mempool.rs)
//! for blocks without transactions, as trace E of
//! `research/work-items/RE-008-node115-consensus-multistep-trace` executes it on node #115
//! bytes (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Order of the checks in the target:
//! 1. `0x2e1da72..0x2e1da7e`: the block round (`QC round + 1`, saturating) below the committed
//!    round (`state+0x380`) is refused (result tag 1, kind 3).
//! 2. `0x2e1da84..0x2e1dbee`: a hash already in the pending map (`state+0x2c0`) is refused
//!    (result tag 1, kind 4).
//! 3. `0x2e1dfd4..0x2e1e106`: the first pending block of the same round, in key order. If there
//!    is one, the round must be above the committed round (`0x2e1e1bf`) and the certified hash
//!    of the round (`state+0x178`) must equal the incoming hash (`0x2e1eb5a`); otherwise the
//!    block is refused (result tag 2, kind `0x10`, both blocks' hash strings). When they are
//!    equal the pending block is removed ("evicting displaced block") and the result reports
//!    the displacement at out+1; its descendants stay pending.
//! 4. `0x2e1e156`: the ancestor walk `0x2e20b00` from the block's parent. Its result only
//!    feeds the transaction filter; a missing ancestor does not stop the registration.
//! 5. `0x2e1e8a2..0x2e1e913`: the boxed block is sent on the channel at `state+0x340`, then
//!    stored (the first insertion turns the sorted ring into a B-tree, `0x23b6fe0`).
//!
//! Not modeled: blocks with transactions (`0x2383660` filters their hashes and the target logs
//! "store_block unknown tx hashes"), TC-justified blocks, the event-log records and the body of
//! `0x2e210f0`, which returns at once while the collection at `state+0x2a0` is empty.

use super::{AncestorChainOutcome, HotStuffVoteState, PendingBlockHeader};

/// The result `0x2e1da10` writes to its out parameter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegisterBlockResult {
    /// Tag 0: stored and sent. `displaced` is the same-round block removed first (out+1 = 1).
    Registered { displaced: Option<[u8; 32]> },
    /// Tag 1, kind 3 (`0x2e1da79`): round below the committed round (out+0x10, out+0x18).
    Stale { round: u64, committed_round: u64 },
    /// Tag 1, kind 4 (`0x2e1dbee`): the hash is already pending (out+9).
    NotNew,
    /// Tag 2, kind `0x10` (`0x2e1ec5a`): `existing` holds the round, and the round is not above
    /// the committed round or its certified hash is not the incoming one.
    RoundConflict { existing: [u8; 32] },
}

/// One registration: the result and, for a stored block, the `0x2e20b00` outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisterBlockReport {
    pub result: RegisterBlockResult,
    pub ancestors: Option<AncestorChainOutcome>,
}

impl HotStuffVoteState {
    /// Reconstructs `0x2e1da10` for a QC-justified block without transactions.
    ///
    /// # Panics
    ///
    /// If the block carries transaction hashes: that path is not reconstructed.
    pub fn register_block(&mut self, block: PendingBlockHeader) -> RegisterBlockReport {
        assert!(
            block.tx_hashes.is_empty(),
            "register_block: the transaction path of 0x2e1da10 is not reconstructed"
        );
        let refused = |result| RegisterBlockReport {
            result,
            ancestors: None,
        };
        let round = block.block_round;
        if round < self.committed_round {
            return refused(RegisterBlockResult::Stale {
                round,
                committed_round: self.committed_round,
            });
        }
        if self.pending_blocks.contains_key(&block.block_hash) {
            return refused(RegisterBlockResult::NotNew);
        }
        let same_round = self
            .pending_blocks
            .values()
            .find(|pending| pending.block_round == round)
            .map(|pending| pending.block_hash);
        let mut displaced = None;
        if let Some(existing) = same_round {
            let certified = self.certified_blocks.get(&round) == Some(&block.block_hash);
            if round <= self.committed_round || !certified {
                return refused(RegisterBlockResult::RoundConflict { existing });
            }
            self.pending_blocks.remove(&existing);
            displaced = Some(existing);
        }
        let ancestors = self.collect_uncommitted_ancestors(block.parent_hash);
        self.pending_blocks.insert(block.block_hash, block);
        RegisterBlockReport {
            result: RegisterBlockResult::Registered { displaced },
            ancestors: Some(ancestors),
        }
    }
}
