#![forbid(unsafe_code)]
//! Real-format Node #115 checkpoint-to-root replay, historical-voter QC
//! verification, persisted restart continuity, and fail-closed corruption
//! controls (`#11359`, target Linux x86-64 node #115 SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Connects:
//! 1. Real `#115` named MessagePack `abci_state.rmp` + native RocksDB 8.1.1
//!    `EvmState` (`Ea`/`Ec`/`Es`) + `lt_hashes.json` via
//!    [`Node115RootReport::from_state_file_extended_with_evm_lt_hashes`] (all 59/59
//!    Exchange slots & 16/16 Locus children, fail-closed on any missing slot or
//!    corrupt/truncated state file).
//! 2. Real `#115` `ClientBlocks` + `SignedActionBundle` wire decoding and
//!    pre-execution Quorum Certificate verification against historical voter
//!    sets (`NvExecution<NvProposers>`) in [`NodeEngine::apply_verified_client_blocks`].
//! 3. Per-slot 59/59 Exchange + 16/16 Locus BLAKE3 root comparison so any root
//!    divergence pinpoints the exact slot(s), and durable checkpoint persistence
//!    (`checkpoint.bin`, `verified_clients.bin`, `lt_hashes.json`) across
//!    process restarts.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use global_constants::ChainName;
use node115_abci::abci_hash::{
    CaptureSlot, ROOT_CAPTURE_SLOT_COUNT, compute_reduction_node_root,
};
use node115_abci::lt_hash::LtHashes;
use node115_abci::state::state_file::read_state_file;
use node115_abci::state::state_maps::read_user_maps;
use node115_rocksdb_checkpoint::OwnedDatabase;

use crate::checkpoint_root::{
    Node115RootReport,
    evm_db_lt_hashes::{encode_lt_hashes_sidecar, read_lt_hashes_sidecar, rebuild_evm_lt_hashes},
};
use crate::client_block_sync::{ClientBlockSyncError, VerifiedBatchSummary};
use crate::engine::{EngineError, NodeEngine};
use node_runtime::peer_sync::{NvExecution, NvProposers};

/// Verified real-format `#115` checkpoint snapshot covering all 59/59 Exchange
/// slots, all 16/16 Locus children, native RocksDB `EvmState` `LtHashes`, and
/// decoded metadata (`height`, `chain`, `user_to_display_name`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node115CheckpointSnapshot {
    pub height: u64,
    pub chain: ChainName,
    pub state_root: [u8; 32],
    pub slot_digests: [[u8; 32]; ROOT_CAPTURE_SLOT_COUNT],
    pub slot_fields: [&'static str; ROOT_CAPTURE_SLOT_COUNT],
    pub locus_digests: [[u8; 32]; 16],
    pub lt_hashes: LtHashes,
    pub display_names: BTreeMap<[u8; 20], String>,
}

/// Typed rejection points for `#11359` real-format replay and validation.
#[derive(Debug)]
pub enum Node115ReplayError {
    Io {
        path: PathBuf,
        message: String,
    },
    StateFileDecode(String),
    RootProjection(String),
    MissingSlots(Vec<(usize, &'static str)>),
    MissingChain,
    ChainMismatch {
        expected: ChainName,
        actual: ChainName,
    },
    UnexpectedInitialRoot {
        height: u64,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    ClientBlockSync(ClientBlockSyncError),
    Engine(EngineError),
    RootMismatch {
        height: u64,
        expected: [u8; 32],
        actual: [u8; 32],
        differing_slots: Vec<(usize, &'static str)>,
    },
}

impl fmt::Display for Node115ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "io error at {}: {message}", path.display()),
            Self::StateFileDecode(msg) => write!(f, "state file decode error: {msg}"),
            Self::RootProjection(msg) => write!(f, "root projection error: {msg}"),
            Self::MissingSlots(slots) => write!(f, "incomplete #115 state root: missing {slots:?}"),
            Self::MissingChain => f.write_str("state file missing Locus chain field"),
            Self::ChainMismatch { expected, actual } => {
                write!(f, "chain mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::UnexpectedInitialRoot {
                height,
                expected,
                actual,
            } => write!(
                f,
                "initial 59-slot root mismatch at height {height}: expected {:?}, actual {:?}",
                expected, actual
            ),
            Self::ClientBlockSync(err) => write!(f, "client block sync error: {err}"),
            Self::Engine(err) => write!(f, "engine error: {err}"),
            Self::RootMismatch {
                height,
                expected,
                actual,
                differing_slots,
            } => write!(
                f,
                "59-slot root mismatch at height {height} (slots {differing_slots:?}): expected {:?}, actual {:?}",
                expected, actual
            ),
        }
    }
}

impl std::error::Error for Node115ReplayError {}

impl From<ClientBlockSyncError> for Node115ReplayError {
    fn from(err: ClientBlockSyncError) -> Self {
        Self::ClientBlockSync(err)
    }
}

impl From<EngineError> for Node115ReplayError {
    fn from(err: EngineError) -> Self {
        Self::Engine(err)
    }
}

/// Inspect a documented real-format `#115` `abci_state.rmp` file paired with an
/// open native RocksDB 8.1.1 `EvmState` shard (`Ea`/`Ec`/`Es`) and checkpoint
/// directory (`lt_hashes.json`), failing closed on any truncation, trailing
/// bytes, corrupt field, or missing slot out of 59/59 Exchange & 16/16 Locus.
pub fn inspect_node115_checkpoint(
    abci_state_rmp: &Path,
    checkpoint_dir: &Path,
    evm_db: &OwnedDatabase,
) -> Result<Node115CheckpointSnapshot, Node115ReplayError> {
    let bytes = std::fs::read(abci_state_rmp).map_err(|e| Node115ReplayError::Io {
        path: abci_state_rmp.to_path_buf(),
        message: e.to_string(),
    })?;
    inspect_node115_checkpoint_bytes(&bytes, checkpoint_dir, evm_db)
}

/// Same as [`inspect_node115_checkpoint`] operating on in-memory `.rmp` bytes.
pub fn inspect_node115_checkpoint_bytes(
    abci_state_rmp_bytes: &[u8],
    checkpoint_dir: &Path,
    evm_db: &OwnedDatabase,
) -> Result<Node115CheckpointSnapshot, Node115ReplayError> {
    let state = read_state_file(abci_state_rmp_bytes)
        .map_err(|e| Node115ReplayError::StateFileDecode(e.to_string()))?;
    let chain = state.chain().ok_or(Node115ReplayError::MissingChain)?;
    let lt_hashes =
        rebuild_evm_lt_hashes(evm_db).map_err(|e| Node115ReplayError::RootProjection(format!("{e:?}")))?;
    // A valid cache can belong to an older checkpoint. Project slot 31
    // from the same rebuilt values returned in the snapshot so a second
    // read cannot select a different sidecar.
    if let Ok(cached) = read_lt_hashes_sidecar(checkpoint_dir) {
        if cached != lt_hashes {
            return Err(Node115ReplayError::RootProjection(
                "lt_hashes.json sidecar does not match the paired EvmState".to_owned(),
            ));
        }
    }
    // As in load_or_rebuild_evm_lt_hashes, saving the sidecar is best effort.
    let _save_res = encode_lt_hashes_sidecar(&lt_hashes)
        .map_err(std::io::Error::other)
        .and_then(|bytes| std::fs::write(checkpoint_dir.join("lt_hashes.json"), bytes));
    let report = Node115RootReport::from_state_file_extended_with_evm_lt_hashes(
        &state,
        Some(&lt_hashes),
    )
    .map_err(|e| Node115ReplayError::RootProjection(format!("{e:?}")))?;
    let display_names = read_user_maps(&state)
        .map_err(|(field, e)| Node115ReplayError::StateFileDecode(format!("{field}: {e}")))?
        .user_to_display_name
        .unwrap_or_default()
        .into_iter()
        .map(|(u, name)| (u.0, name))
        .collect();
    snapshot_from_report(&report, chain, lt_hashes, display_names)
}

/// Build a [`Node115CheckpointSnapshot`] from an already-constructed
/// [`Node115RootReport`] (e.g. compact-image oracle or named state file),
/// failing closed if any of the 59 Exchange slots or 16 Locus children is missing.
pub fn snapshot_from_report(
    report: &Node115RootReport,
    chain: ChainName,
    lt_hashes: LtHashes,
    display_names: BTreeMap<[u8; 20], String>,
) -> Result<Node115CheckpointSnapshot, Node115ReplayError> {
    let missing: Vec<(usize, &'static str)> = report
        .missing_slots()
        .map(|s| (s.index, s.field))
        .collect();
    if !missing.is_empty() {
        return Err(Node115ReplayError::MissingSlots(missing));
    }
    let state_root = report
        .compute_state_root()
        .map_err(|e| Node115ReplayError::RootProjection(e.to_string()))?;

    let mut slot_digests = [[0u8; 32]; ROOT_CAPTURE_SLOT_COUNT];
    let mut slot_fields = [""; ROOT_CAPTURE_SLOT_COUNT];
    for slot in report.slots() {
        slot_fields[slot.index] = slot.field;
        match slot.capture {
            Some(CaptureSlot::Value(node)) => {
                slot_digests[slot.index] = compute_reduction_node_root(node)
                    .map_err(|e| Node115ReplayError::RootProjection(format!("slot {}: {e:?}", slot.index)))?;
            }
            Some(CaptureSlot::Empty) => {
                slot_digests[slot.index] = node115_abci::abci_hash::blake3_hash(b"empty");
            }
            Some(CaptureSlot::Omitted) => {
                slot_digests[slot.index] = node115_abci::abci_hash::blake3_hash(b"omitted");
            }
            None => {
                return Err(Node115ReplayError::MissingSlots(vec![(
                    slot.index,
                    slot.field,
                )]));
            }
        }
    }

    let mut locus_digests = [[0u8; 32]; 16];
    for child in report.locus_children() {
        let node = child.capture.ok_or_else(|| {
            Node115ReplayError::RootProjection(format!("missing locus child {}.{}", child.index, child.field))
        })?;
        locus_digests[child.index] = compute_reduction_node_root(node)
            .map_err(|e| Node115ReplayError::RootProjection(format!("locus {}: {e:?}", child.index)))?;
    }

    Ok(Node115CheckpointSnapshot {
        height: report.height(),
        chain,
        state_root,
        slot_digests,
        slot_fields,
        locus_digests,
        lt_hashes,
        display_names,
    })
}

/// Compare all 59 Exchange slot digests individually and return every slot
/// `(index, field)` whose BLAKE3 digest differs.
pub fn diff_59_slots(
    expected: &Node115CheckpointSnapshot,
    actual: &Node115CheckpointSnapshot,
) -> Vec<(usize, &'static str)> {
    (0..ROOT_CAPTURE_SLOT_COUNT)
        .filter(|&i| expected.slot_digests[i] != actual.slot_digests[i])
        .map(|i| (i, expected.slot_fields[i]))
        .collect()
}

/// Replay driver binding a documented real-format `#115` checkpoint (`H`,
/// 59/59 Exchange + 16/16 Locus state root) to a persistent [`NodeEngine`]
/// executing certified `#115` `ClientBlocks` with pre-execution historical-voter
/// QC verification, durable restarts, and 59-slot post-replay verification.
pub struct Node115ReplaySession {
    engine: NodeEngine,
    checkpoint: Node115CheckpointSnapshot,
    last_durable_height: u64,
    last_durable_round: u64,
}

impl Node115ReplaySession {
    /// Bootstrap or restart from a documented `#115` `abci_state.rmp` + native
    /// RocksDB `EvmState` checkpoint + persistent `NodeEngine` data directory.
    ///
    /// Fails closed before mutating any state if `abci_state.rmp` is truncated
    /// or corrupt, any of the 59/59 Exchange or 16/16 Locus slots is missing,
    /// `chain` disagrees with `locus.chn`, `expected_root` mismatches, or the
    /// persisted `NodeEngine` checkpoint (`checkpoint.bin` / `verified_clients.bin`)
    /// is corrupt.
    pub fn open(
        chain: ChainName,
        data_dir: &Path,
        abci_state_rmp: &Path,
        checkpoint_dir: &Path,
        evm_db: &OwnedDatabase,
        expected_root: Option<[u8; 32]>,
    ) -> Result<Self, Node115ReplayError> {
        let checkpoint = inspect_node115_checkpoint(abci_state_rmp, checkpoint_dir, evm_db)?;
        if checkpoint.chain != chain {
            return Err(Node115ReplayError::ChainMismatch {
                expected: chain,
                actual: checkpoint.chain,
            });
        }
        if let Some(expected) = expected_root {
            if checkpoint.state_root != expected {
                return Err(Node115ReplayError::UnexpectedInitialRoot {
                    height: checkpoint.height,
                    expected,
                    actual: checkpoint.state_root,
                });
            }
        }
        let engine = NodeEngine::open_or_restore(chain, data_dir)?;
        let last_durable_height = engine.latest_height();
        let last_durable_round = engine.latest_round();
        Ok(Self {
            engine,
            checkpoint,
            last_durable_height,
            last_durable_round,
        })
    }

    pub fn engine(&self) -> &NodeEngine {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut NodeEngine {
        &mut self.engine
    }

    pub fn checkpoint(&self) -> &Node115CheckpointSnapshot {
        &self.checkpoint
    }

    pub fn last_durable_height(&self) -> u64 {
        self.last_durable_height
    }

    pub fn last_durable_round(&self) -> u64 {
        self.last_durable_round
    }

    /// Decode and verify `#115` `ClientBlocks` + `SignedActionBundle`
    /// attachments against the historical voter set and quorum threshold in
    /// `consensus` BEFORE applying any block. On rejection, no durable height
    /// or persisted checkpoint advances.
    pub fn apply_certified_client_blocks(
        &mut self,
        wire_reply: &[u8],
        limit: u64,
        consensus: &NvExecution<NvProposers>,
    ) -> Result<VerifiedBatchSummary, Node115ReplayError> {
        Ok(self
            .engine
            .apply_verified_client_blocks(wire_reply, limit, consensus)?)
    }

    /// Persist a durable checkpoint (`checkpoint.bin`, `verified_clients.bin`,
    /// `lt_hashes.json`, RocksDB shards) and advance `last_durable_height`.
    pub fn persist_durable(&mut self) -> Result<PathBuf, Node115ReplayError> {
        let path = self.engine.persist_checkpoint()?;
        self.last_durable_height = self.engine.latest_height();
        self.last_durable_round = self.engine.latest_round();
        Ok(path)
    }

    /// Compare a post-replay `#115` checkpoint (`abci_state.rmp` + native
    /// RocksDB `EvmState`) against an expected 59/59 `#115` snapshot, reporting
    /// exact differing slot indices if any slot or root disagrees.
    pub fn verify_post_replay_root(
        &mut self,
        abci_state_rmp: &Path,
        checkpoint_dir: &Path,
        evm_db: &OwnedDatabase,
        expected: &Node115CheckpointSnapshot,
    ) -> Result<Node115CheckpointSnapshot, Node115ReplayError> {
        let actual = inspect_node115_checkpoint(abci_state_rmp, checkpoint_dir, evm_db)?;
        let differing_slots = diff_59_slots(expected, &actual);
        if actual.state_root != expected.state_root || !differing_slots.is_empty() {
            return Err(Node115ReplayError::RootMismatch {
                height: actual.height,
                expected: expected.state_root,
                actual: actual.state_root,
                differing_slots,
            });
        }
        self.checkpoint = actual.clone();
        Ok(actual)
    }
}
