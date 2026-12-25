//! State-request arm of the startup peer at 0x2ad7140.

use bincode_fork::ByteVec;
use net_utils::{
    AbciStreamGreeting, FramedTcpStream, GreetingHash, WireSignature,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node115_abci::abci_hash::{
    ReductionNode, compute_linked_l1_digest, compute_reduction_node_root,
};
use node115_abci::blake3::compute_vote_digest;

use super::{EvmCheckpointHome, EvmCheckpointStore};
use crate::{Chain, NodeError};

/// Inputs to the two startup quorum layouts. Signatures cover `message`,
/// the BLAKE3 digest of the MessagePack pair (height, hex L1 hash).
#[derive(Debug, PartialEq, Eq)]
pub struct StateVote {
    pub height: u64,
    pub l1_hash: [u8; 32],
    pub message: [u8; 32],
}

impl StateVote {
    pub(super) fn new(height: u64, l1_hash: [u8; 32]) -> Self {
        Self {
            height,
            l1_hash,
            message: compute_vote_digest(height, &l1_hash),
        }
    }

    // #115 0x2ad8842 and 0x5444e00 share both list checks in this order.
    pub(super) fn check_lists(
        &self,
        left: &[WireSignature],
        right: &[WireSignature],
        mut check: impl FnMut(&Self, StateQuorum<'_>) -> bool,
    ) -> Result<(), NodeError> {
        if !check(self, StateQuorum::Left(left)) || !check(self, StateQuorum::Right(right)) {
            return Err(NodeError::L1HashNoQuorum);
        }
        Ok(())
    }
}

/// Signature lists have two ordered gates. The map path has one combined
/// decision. The rows here are the original wire entries, before key
/// normalization by [`super::state_quorum`].
#[derive(Debug)]
pub enum StateQuorum<'a> {
    Left(&'a [WireSignature]),
    Right(&'a [WireSignature]),
    Maps {
        left: &'a [([u8; 20], WireSignature)],
        right: &'a [([u8; 20], WireSignature)],
    },
}

/// State at the handoff to the join stage. The ABCI digest is the peer's
/// input to the linked hash. Validation against restored state occurs later.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceivedGossipState {
    pub height: u64,
    pub serialized_state: ByteVec,
    pub l1_hash: [u8; 32],
    pub abci_digest: [u8; 32],
    pub evm_bytes: u64,
}

/// The MessagePack decoder and state builder supplied by the application.
/// Decoding runs on the state worker. Building and capture run on the
/// receiving thread, in that order, after EVM receipt has finished.
pub trait GossipStateRestore {
    type Decoded: Send + 'static;
    type State;

    /// Return the persisted height (state +0x28) and the decoded state.
    fn decode(serialized: &[u8]) -> Option<(u64, Self::Decoded)>;

    /// Attach the received checkpoint and return the chain of the resulting
    /// state (+0xb9a). The height already matches the persisted state.
    fn build(
        &mut self,
        decoded: Self::Decoded,
        home: &EvmCheckpointHome,
        height: u64,
    ) -> (Chain, Self::State);

    /// Capture the restored state tree using the mode-1 path at 0x5646bdb.
    fn capture(&mut self, state: &Self::State) -> ReductionNode;
}

/// A native restore can fail while materializing the shard or projecting
/// the checked message. Borrow the worker's original bytes during capture so
/// a typed decoder need not retain a second copy of the state greeting.
pub trait TryGossipStateRestore {
    type Decoded: Send + 'static;
    type State;

    fn try_decode(serialized: &[u8]) -> Result<(u64, Self::Decoded), NodeError>;
    fn try_build(
        &mut self,
        decoded: Self::Decoded,
        home: &EvmCheckpointHome,
        height: u64,
    ) -> Result<(Chain, Self::State), NodeError>;
    fn try_capture(
        &mut self,
        state: &Self::State,
        serialized: &[u8],
    ) -> Result<ReductionNode, NodeError>;
}

impl<R: GossipStateRestore> TryGossipStateRestore for R {
    type Decoded = R::Decoded;
    type State = R::State;

    fn try_decode(serialized: &[u8]) -> Result<(u64, Self::Decoded), NodeError> {
        R::decode(serialized).ok_or_else(|| NodeError::AbciStateDeserialize(String::new()))
    }

    fn try_build(
        &mut self,
        decoded: Self::Decoded,
        home: &EvmCheckpointHome,
        height: u64,
    ) -> Result<(Chain, Self::State), NodeError> {
        Ok(self.build(decoded, home, height))
    }

    fn try_capture(&mut self, state: &Self::State, _: &[u8]) -> Result<ReductionNode, NodeError> {
        Ok(self.capture(state))
    }
}

/// State and original greeting evidence carried by the successful join.
#[derive(Debug, PartialEq, Eq)]
pub struct RestoredGossipState<S> {
    pub state: S,
    pub height: u64,
    pub serialized_state: ByteVec,
    pub hash: Box<GreetingHash>,
    pub evm_bytes: u64,
}

/// Greeting payload after quorum and linked hash checks, before restore.
#[derive(Debug)]
pub struct AdmittedState {
    pub serialized_state: ByteVec,
    pub height: u64,
    pub hash: Box<GreetingHash>,
    pub l1_hash: [u8; 32],
    pub abci_digest: [u8; 32],
}

impl EvmCheckpointHome {
    /// 0x2b686fc selects this ceiling for a state request.
    pub const STATE_GREETING_LIMIT: u64 = 4_000_000_000;

    /// Request state on an already connected stream. The quorum callback
    /// must check the indicated evidence against the local trust configuration
    /// for the supplied height and L1 hash. A positive decision alone does
    /// not admit the checkpoint. The linked digest must also agree.
    pub fn request_state(
        &self,
        stream: &mut FramedTcpStream,
        group: BroadcastGroup,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
        store: &mut impl EvmCheckpointStore,
    ) -> Result<ReceivedGossipState, NodeError> {
        let AdmittedState {
            serialized_state,
            height,
            l1_hash,
            abci_digest,
            ..
        } = Self::state_greeting(stream, group, quorum)?;
        let evm_bytes = self.receive(height, stream, store)?;
        Ok(ReceivedGossipState {
            height,
            serialized_state,
            l1_hash,
            abci_digest,
            evm_bytes,
        })
    }

    /// Restore a startup snapshot. As in request_state, the caller must
    /// verify each quorum request against its local trust configuration.
    /// The worker owns the blob, so a failed page read can safely detach it.
    pub fn restore_state<R: GossipStateRestore>(
        &self,
        stream: &mut FramedTcpStream,
        group: BroadcastGroup,
        chain: Chain,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
        store: &mut impl EvmCheckpointStore,
        restore: &mut R,
    ) -> Result<RestoredGossipState<R::State>, NodeError> {
        let admitted = Self::state_greeting(stream, group, quorum)?;
        self.restore_admitted(
            admitted,
            |limit| {
                stream
                    .recv_limited_bincode(limit)
                    .map_err(|e| e.to_string())
            },
            chain,
            store,
            restore,
        )
    }

    /// Continue a checked greeting on its original connection. The reader
    /// must enforce the supplied limit on both framing and decoding.
    pub fn restore_admitted<R: TryGossipStateRestore>(
        &self,
        admitted: AdmittedState,
        mut read: impl FnMut(u64) -> Result<net_utils::EvmKvsMsg, String>,
        chain: Chain,
        store: &mut impl EvmCheckpointStore,
        restore: &mut R,
    ) -> Result<RestoredGossipState<R::State>, NodeError> {
        let AdmittedState {
            serialized_state,
            height,
            hash,
            abci_digest,
            ..
        } = admitted;
        // 0x2ad8f28 launches the decoder before the first directory probe.
        let worker = std::thread::spawn(move || {
            let decoded = R::try_decode(&serialized_state.0);
            (decoded, serialized_state)
        });
        // On this edge the receiver already cleaned up the failed height.
        // Dropping the handle detaches the thread (0x2ada121).
        let evm_bytes = self.receive_from(height, &mut read, store)?;
        let result = (|| {
            let (decoded, serialized_state) = worker.join().map_err(|_| NodeError::ThreadJoin)?;
            let (found, decoded) = decoded?;
            if height != found {
                return Err(NodeError::L1HashHeightMismatch {
                    expected: height,
                    found,
                });
            }
            let (actual_chain, state) = restore.try_build(decoded, self, height)?;
            if actual_chain != chain {
                return Err(NodeError::Chain);
            }
            let tree = restore.try_capture(&state, &serialized_state.0)?;
            // 0x41c526f and 0x41c5273 clear both halves on serialization
            // failure. The join compares that digest normally. An unavailable
            // capture already returned above and cannot take this path.
            let computed = compute_reduction_node_root(&tree).unwrap_or([0; 32]);
            if computed != abci_digest {
                return Err(NodeError::AbciDigestMismatch {
                    computed,
                    quorum: abci_digest,
                });
            }
            Ok(RestoredGossipState {
                state,
                height,
                serialized_state,
                hash,
                evm_bytes,
            })
        })();
        if result.is_err() {
            // 0x2ada3d2..0x2ada414 removes even a marked checkpoint.
            let path = self.directory(height);
            if store.is_dir(&path) {
                let _ = store.remove_dir(&path);
            }
        }
        result
    }

    fn state_greeting(
        stream: &mut FramedTcpStream,
        group: BroadcastGroup,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
    ) -> Result<AdmittedState, NodeError> {
        stream
            .send_bincode(TcpGreeting {
                send_abci: true,
                broadcast_group: group,
                id: TcpId::Live,
            })
            .map_err(|e| NodeError::Gossip(e.to_string()))?;
        // 0x2b686fc selects this limit for both framing and bincode.
        let reply = stream
            .recv_limited_bincode(Self::STATE_GREETING_LIMIT)
            .map_err(|e| NodeError::Gossip(e.to_string()))?;
        Self::admit_state_reply(reply, quorum)
    }

    /// Apply state greeting checks to an already decoded connector reply.
    pub fn admit_state_reply(
        reply: AbciStreamGreeting,
        mut quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
    ) -> Result<AdmittedState, NodeError> {
        let (serialized_state, height, hash) = match reply {
            AbciStreamGreeting::Kind0 { blob, height, hash } => (blob, height, hash),
            AbciStreamGreeting::Kind1 { .. } | AbciStreamGreeting::Kind3 => {
                return Err(NodeError::PeerInconsistentGreeting);
            }
            AbciStreamGreeting::Kind2 => return Err(NodeError::PeerNoQuorumL1Hash),
            AbciStreamGreeting::Kind4 => return Err(NodeError::PeerFull),
            AbciStreamGreeting::Kind5 => return Err(NodeError::PeerRateLimit),
        };
        let (l1_hash, abci_digest) = match hash.as_ref() {
            GreetingHash::Signatures {
                first,
                left,
                right,
                last,
            } => {
                // Both gates receive the result of 0x2ad87fc. A rejection
                // at 0x2ad884a skips the second gate.
                StateVote::new(height, *first).check_lists(left, right, quorum)?;
                (*first, *last)
            }
            GreetingHash::Maps {
                first,
                left,
                right,
                last,
            } => {
                // 0x5647226 hashes the same pair inside the map checker.
                let vote = StateVote::new(height, *first);
                if !quorum(&vote, StateQuorum::Maps { left, right }) {
                    return Err(NodeError::L1HashNoQuorum);
                }
                (*first, *last)
            }
            GreetingHash::Fixed(_) => return Err(NodeError::PeerInconsistentGreeting),
        };
        // 0x2ad8dc1..0x2ad8df6 compares all 32 bytes before the first
        // directory probe. The separate height is not part of this hash.
        let computed = compute_linked_l1_digest(&serialized_state.0, &abci_digest);
        if computed != l1_hash {
            return Err(NodeError::L1HashMismatch {
                computed,
                quorum: l1_hash,
            });
        }
        Ok(AdmittedState {
            height,
            serialized_state,
            l1_hash,
            abci_digest,
            hash,
        })
    }
}
