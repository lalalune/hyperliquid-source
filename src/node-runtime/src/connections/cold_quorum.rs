//! Cold quorum worker at #115 0x5444cb0 and 0x59ed8f0, after state capture.

use std::{fmt, sync::LazyLock};

use net_utils::WireSignature;
use node115_abci::abci_hash::compute_linked_l1_digest;

use super::{StateQuorum, StateVote};

/// The two lists and L1 hash read from the cold quorum record.
/// Its lookup height is separate from the state height used for voting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdQuorum {
    pub left: Vec<WireSignature>,
    pub right: Vec<WireSignature>,
    pub l1_hash: [u8; 32],
}

/// The two owned buffers, scalar and root forwarded by the worker.
/// Only the first buffer and root participate in the linked L1 digest.
/// The meaning of the second buffer and word remains unresolved.
#[derive(Debug, PartialEq, Eq)]
pub struct ColdSnapshot {
    pub serialized_state: Vec<u8>,
    pub auxiliary: Vec<u8>,
    pub word: u64,
    pub abci_digest: [u8; 32],
}

#[derive(PartialEq, Eq)]
struct L1Hash([u8; 32]);

impl fmt::Debug for L1Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("L1Hash(0x")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

impl ColdQuorum {
    /// Check a captured state before publishing it. Supply the height from
    /// the same state (+0x28), the chain-bound [super::state_signature_quorum]
    /// callback and the shared lazy value tested at 0x64f01d8.
    ///
    /// # Panics
    /// The native worker asserts on a mismatched hash (node.rs:1023) and
    /// unwraps the two list checks (node.rs:1030). Neither failure forces
    /// the lazy value. A panic in its initializer propagates to the caller.
    pub fn check_snapshot<T, F: FnOnce() -> T>(
        &self,
        state_height: u64,
        snapshot: ColdSnapshot,
        check: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
        mode: &LazyLock<T, F>,
    ) -> ColdSnapshot {
        // Bind in native ownership order. Unwind releases auxiliary first.
        let ColdSnapshot {
            serialized_state,
            auxiliary,
            word,
            abci_digest,
        } = snapshot;
        let computed = L1Hash(compute_linked_l1_digest(&serialized_state, &abci_digest));
        let quorum = L1Hash(self.l1_hash);
        assert_eq!(
            computed, quorum,
            "cold quorum l1 hash mismatch: computed={computed:?} quorum={quorum:?}"
        );

        // 0x5444dc9 / 0x59eda31 construct one message for both lists.
        StateVote::new(state_height, self.l1_hash)
            .check_lists(&self.left, &self.right, check)
            .unwrap();
        LazyLock::force(mode);
        ColdSnapshot {
            serialized_state,
            auxiliary,
            word,
            abci_digest,
        }
    }
}
