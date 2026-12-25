//! Block registration `0x2e1da10..0x2e1f73c` (`register_block`, node/src/consensus/mempool.rs)
//! for QC-justified blocks (with transactions since trace H), as trace E of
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
//! 5. `0x2e1e296..0x2e1e5ac`: each transaction hash is searched in the committed-hash set
//!    (`state+0xd8`) and in the ancestor set; both results are discarded.
//! 6. `0x2e1e61a`: `0x2383660` collects the hashes that `0x2e1f740` finds in neither batch map;
//!    when there are any, the "store_block unknown tx hashes" record is written. They do not stop
//!    the registration (trace H).
//! 7. `0x2e1e8a2..0x2e1e913`: the boxed block is sent on the channel at `state+0x340`, then
//!    stored (the first insertion turns the sorted ring into a B-tree, `0x23b6fe0`).
//! 8. After insertion, `0x2e1f0f0..0x2e1f104` tests the same-round entry saved by the scan.
//!    Only a displacement calls `0x2e210f0` to retain fallback batches carried by pending blocks.
//!    The new block and surviving descendants both count. Trace E reaches this with an empty
//!    second map. Trace I exercises the same filter on commit.
//!
//! Event-log records are not emitted here.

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
    /// For a stored block: its transaction hashes in neither batch map (`0x2383660`), in order.
    pub unknown_tx_hashes: Vec<[u8; 32]>,
}

impl HotStuffVoteState {
    fn pending_in_round(&self, round: u64) -> Option<[u8; 32]> {
        self.pending_blocks
            .values()
            .find(|pending| pending.block_round == round)
            .map(|pending| pending.block_hash)
    }

    /// The three refusals of `0x2e1da10`. The event handler makes the same tests before it checks
    /// a block's signature (`0x2e0b4cd..0x2e0b550`, `0x2e0ec39..0x2e0edbb`).
    pub(super) fn registration_refusal(&self, hash: &[u8; 32], round: u64) -> Option<RegisterBlockResult> {
        if round < self.committed_round {
            return Some(RegisterBlockResult::Stale {
                round,
                committed_round: self.committed_round,
            });
        }
        if self.pending_blocks.contains_key(hash) {
            return Some(RegisterBlockResult::NotNew);
        }
        let existing = self.pending_in_round(round)?;
        let certified = self.certified_blocks.get(&round) == Some(hash);
        (round <= self.committed_round || !certified)
            .then_some(RegisterBlockResult::RoundConflict { existing })
    }

    /// Reconstructs `0x2e1da10`.
    pub fn register_block(&mut self, block: PendingBlockHeader) -> RegisterBlockReport {
        let refused = |result| RegisterBlockReport {
            result,
            ancestors: None,
            unknown_tx_hashes: Vec::new(),
        };
        if let Some(result) = self.registration_refusal(&block.block_hash, block.block_round) {
            return refused(result);
        }
        let displaced = self.pending_in_round(block.block_round);
        if let Some(existing) = &displaced {
            self.pending_blocks.remove(existing);
        }
        let ancestors = self.collect_uncommitted_ancestors(block.parent_hash);
        let unknown_tx_hashes = block
            .tx_hashes
            .iter()
            .filter(|hash| {
                !self.local_tx_sizes.contains_key(*hash) && !self.fallback_tx_sizes.contains_key(*hash)
            })
            .copied()
            .collect();
        self.pending_blocks.insert(block.block_hash, block);
        if displaced.is_some() {
            self.retain_carried_second_map();
        }
        RegisterBlockReport {
            result: RegisterBlockResult::Registered { displaced },
            ancestors: Some(ancestors),
            unknown_tx_hashes,
        }
    }
}
