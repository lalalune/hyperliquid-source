//! Native named-state join, #115 0x5646a09..0x5646cad. The private
//! destination layout and errors for unsupported projections are local.
use super::{CatchUpPeers, select};
use crate::gossip::NativeEvmState;
use node_runtime::{
    Chain, EvmCheckpointHome, NodeError, RestoredGossipState, StateQuorum, StateVote,
    connections::TryGossipStateRestore,
};
use node115_abci::{
    abci_hash::{ReductionNode, reduce_top_level_capture},
    state::{
        named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint},
        state_file::read_state_file,
    },
};
use node115_db::db_home::{CheckpointMode, DbHome, Staging};
use std::{
    fs,
    io::{Read, Write},
    net::SocketAddrV4,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::Duration,
};

/// A checked startup state with the open live EVM shard. The hash tuple
/// belongs to the instant of the join. Mutations require a new capture.
pub struct NativeNamedState {
    pub named: NamedCheckpoint,
    pub evm: NativeEvmState,
}

struct NamedRestore(DbHome);

fn storage_error(e: impl std::fmt::Display) -> NodeError {
    NodeError::EvmKvsRead(e.to_string())
}

impl NamedRestore {
    fn prepare(root: &Path) -> Result<(EvmCheckpointHome, Staging, Self), NodeError> {
        let base = root
            .to_str()
            .filter(|_| root.is_absolute() && root.file_name().is_some())
            .ok_or_else(|| storage_error("expected an absolute UTF-8 restore path"))?;
        let live = NativeEvmState::destination(&root.join("live")).map_err(storage_error)?;
        // Only a fresh directory under a caller-owned parent can contain
        // these two siblings. Never clear a preexisting live directory.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .map_err(storage_error)?;
        Ok((
            EvmCheckpointHome(format!("{base}/incoming")),
            Staging::new(base),
            Self(live),
        ))
    }
}

impl TryGossipStateRestore for NamedRestore {
    type Decoded = NamedCheckpoint;
    type State = NativeNamedState;

    fn try_decode(serialized: &[u8]) -> Result<(u64, NamedCheckpoint), NodeError> {
        let named = decode_named_checkpoint(serialized)
            .map_err(|e| NodeError::AbciStateDeserialize(e.to_string()))?;
        Ok((named.locus.ctx.height, named))
    }

    fn try_build(
        &mut self,
        named: NamedCheckpoint,
        home: &EvmCheckpointHome,
        height: u64,
    ) -> Result<(Chain, NativeNamedState), NodeError> {
        let selected = select(home, height);
        let evm = NativeEvmState::restore_selected(&self.0, selected, CheckpointMode::Checkpoint)
            .map_err(storage_error)?;
        Ok((
            Chain::from(named.locus.chn),
            NativeNamedState { named, evm },
        ))
    }

    fn try_capture(
        &mut self,
        state: &NativeNamedState,
        serialized: &[u8],
    ) -> Result<ReductionNode, NodeError> {
        // Only after the built chain agrees (0x5646ba8). Reuse the very
        // frame the worker decoded. There is no fallback for unknown slots.
        let frame = read_state_file(serialized)
            .map_err(|e| NodeError::AbciStateDeserialize(e.to_string()))?;
        let inputs = frame
            .root_inputs_extended_with_evm_lt_hashes(Some(state.evm.hashes()))
            .map_err(|e| NodeError::AbciStateDeserialize(format!("{e:?}")))?;
        if inputs.height != state.evm.selected.height
            || inputs.locus.iter().any(Option::is_none)
            || inputs.slots.iter().any(Option::is_none)
        {
            return Err(NodeError::AbciStateDeserialize(
                "incomplete or inconsistent named state capture".into(),
            ));
        }
        Ok(ReductionNode::Nested(reduce_top_level_capture(
            inputs.slots.map(Option::unwrap),
        )))
    }
}

impl CatchUpPeers<'_> {
    /// Restore the admitted named frame and its EVM pages on one stream.
    /// The caller verifies quorum and supplies a new absolute path under
    /// a private parent. Linux `cp -al` needs a single filesystem. Failed
    /// joins may leave a live copy and backup for inspection, so select a
    /// fresh root on retry. Only an Ok result has passed the root check.
    pub fn restore_named_state_native<Stream: Read + Write>(
        &mut self,
        random_word: impl FnMut() -> u64,
        connect: impl FnOnce(SocketAddrV4, Duration) -> Result<Stream, NodeError>,
        quorum: impl FnMut(&StateVote, StateQuorum<'_>) -> bool,
        root: &Path,
    ) -> Option<Result<RestoredGossipState<NativeNamedState>, NodeError>> {
        self.restore_native(random_word, connect, quorum, || NamedRestore::prepare(root))
    }
}
