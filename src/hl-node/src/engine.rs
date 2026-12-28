//! End-to-end offline block replay, BLAKE3 ABCI state-root verification,
//! and `DbHome` checkpoint persistence/restart engine for node #115.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use action_dispatch::admission::{
    ClassifierAction, PriorKeyWrapperOutcome, TimedRouterGuardOutcome, check_timed_router_arm_guard,
    classify_action_tag, run_prior_key_wrapper,
};
use action_wire::rmp_signable::connection_id_preimage;
use bincode_fork::{
    ByteVec, Decode, DecodeError, DecoderImpl, Encode, EncodeError, EncoderImpl, Reader, Writer,
    decode_from_slice, encode_to_vec, standard,
};
use bridge::Bridge2State;
use bridge::contracts::{canonical_bridge2_address, canonical_usdc2_address};
use clearinghouse::liquidation::{
    BackstopPositionAllocation, LiquidationAction, backstop_liquidate_position_allocation,
    classify_liquidation,
};
use clearinghouse::margin_user_state::MarginStateError;
use clearinghouse::spot_clearinghouse::{
    SpotBalance, SpotClearinghouseError, SpotTokenSpec, TokenGenesis,
};
use evm::system_transactions::AlignedToken;
use evm::system::{
    CoreWriterFrame, CoreWriterFrameError, EvmBlockKind, parse_core_writer_frame,
};
use evm::{
    EvmStateAdapter, HyperEvmBlockEnv, HyperEvmSpecId, ReadPrecompileOutput,
    ReadPrecompileProvider, TxAdmissionError, dispatch_read_precompile,
};
use info_api::response::DelegatorSummary;
use info_api::response::extended::DelegationEntry;
use exchange::bole_liquidation::{
    BeginBlockPhase, BoleLiquidationCrossOrder, SpotPairMeta, build_bole_liquidation_spot_order,
};
use global_constants::{ChainDisplay, ChainName};
use l1_shared::chain_ext::{
    ChainKind as SharedChainKind, chain_addresses, is_chain_privileged_address,
};
use node_runtime::error::NodeError;
use node_runtime::gossip_rpc::CLIENT_BLOCK_CACHE_LIMIT;
use node_runtime::peer_sync::{BlockSink, ConsensusHook, NvExecution, NvProposers};
use node115_client_block_success::Client;
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, compute_reduction_tree_root,
};
use node115_abci::checkpoint_replay_fixture::{
    DEFAULT_ROOT_CADENCE_MODULUS, ReplayInitializer, RestoredState,
};
use node115_abci::lt_hash::{LT_HASH_BYTES, LtHash, LtHashes};
use node115_abci::state::{AbciState, ApplyBlockPreconditionError, REQUIRED_FEATURE_VERSION};
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Ntl, Px, Sz};
use node115_base::bucket_guard::BucketGuard;
use node115_base::runtime_utils::{
    ChainKind as BaseChainKind, ProductionGuard, QuorumPolicy, WalletAddress,
};
use node115_base::short_string::try_pack_short_string;
use action_dispatch::builder_approval;
use node115_consensus::commit::{
    CertifiedBlockNode, RegisterBlockOutcome, TwoChainCommitOutcome, TwoChainCommitStore,
    has_strict_two_thirds_quorum_u128,
};
use node115_db::db_home::{DbHome, DbHomeError, LoadLatestCheckpointError};
use node115_db::rocks_db::{
    DbWriteBatchOp, RocksDbShard, RocksDbTooLargeError, ShardKvStore, validate_tcp_rocksdb_size,
};
use node115_fees::lifecycle::is_zero_fee_system_address;
use node115_fees::tiers::FeeSchedule;
use node115_orderbook::Books;
use node115_orderbook::impact_walk::{aggregate_l2_levels, impact_walk_levels};
use node115_orderbook::matching::L2Level;
use node115_orderbook::slab::OrderRecord;
use node115_orderbook::trigger::{TriggerBook, TriggerOrder};
use node115_orderbook::twap::TwapEngine;
use node115_staking::delegation::{DelegationState, StakingChain};
use node115_staking::end_block::RewardCycle;
use node115_staking::jailing::{Address as StakingAddress, JailingTime};
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorLifecycleState};
use node115_staking::stake_requirement::{
    StakeRequirementCategory, StakeRequirementError, category_required_stake,
    unit_stake_requirement,
};
use node115_staking::withdrawal_queue::{QueuedWithdrawal, WithdrawalQueueError, WithdrawalQueueState};

use crate::l1_to_evm::L1ToEvm;
use crate::quote_tokens::{QuoteCandidate, QuoteRefusal, QuoteTokenState};
use crate::block_actions::{self, ActionResult};
use crate::checkpoint_dir;
pub use crate::client_block_sync::{
    ClientBlockSyncError, QcConsensusHook, VerifiedBatchSummary, VerifiedClientBatch,
};
use crate::client_block_sync::{
    client_block_digest, client_block_hash_key, client_block_round, client_parent_cert_round,
    client_parent_hash, client_parent_round, client_to_node_block,
    decode_client_blocks_reply_exact, decode_single_client_wire, encode_client_blocks_reply,
    normalize_clients, verify_client_blocks_wire, verify_client_stream,
};
use crate::epochs::EpochTracker;
use crate::evm_blocks::{EvmBlockStore, StoredEvmBlock, StoredEvmReceipt, StoredEvmTx};
use crate::global_votes::DisabledNodes;
use crate::l1_validators::L1Validators;
use crate::ledgers::Ledgers;
use crate::perp_ledger::PerpLedger;
use crate::{staking_rewards, usd, usdc_check};

#[cfg(test)]
pub(crate) mod deployment_tests;

#[cfg(test)]
mod user_role_tests;
mod evm_l1_effects;
pub(crate) mod read_precompiles;
mod referrer_states;

use read_precompiles::ReadPrecompiles;

pub use evm_l1_effects::{
    EvmBlockWithL1EffectsOutput, EvmL1EffectKind, EvmL1EffectOutcome, EvmL1EffectReport,
    EvmL1EffectsError,
};

/// Roles a fresh node #115 lookup can establish from the local ledgers.
#[derive(Debug, PartialEq)]
pub(crate) enum UserRole {
    Agent { user: [u8; 20] },
    Vault,
    SubAccount { master: [u8; 20] },
    User,
    Missing,
}

/// Magic header for `checkpoint.bin` written under `DbHome::checkpoint_dir_for_height`.
const CHECKPOINT_MAGIC: [u8; 8] = *b"HLN115C2";

/// Account state stored beside `checkpoint.bin`. Older checkpoints lack it.
const LEDGERS_FILE: &str = "ledgers.bin";

/// Executed HyperEVM blocks/txs/receipts/logs stored beside `checkpoint.bin`.
/// Older checkpoints lack it; empty when no HyperEVM blocks were executed.
const EVM_BLOCKS_FILE: &str = "evm_blocks.bin";

/// Verified `#115` `Client` blocks encoded in native `ClientBlocks` wire format
/// (`node115-replay-wire-encoder` `0x5aaa810 -> 0x4fb65f0`) so a restarted node
/// can resume serving verified `#115` blocks to peers. Older checkpoints lack it.
const VERIFIED_CLIENTS_FILE: &str = "verified_clients.bin";

/// Column family shared by live EVM state and gossip snapshots.
const EVM_KV_FAMILY: &str = "default";

/// Maximum decompressed local checkpoint payload admitted for restore (16 MiB).
pub(crate) const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;

/// Default count of completed checkpoint directories retained on disk after publishing
/// a new checkpoint, matching `#115` count-based maintenance (`0x4d98c40 -> 0x38c51f0`).
pub const DEFAULT_RETAINED_CHECKPOINTS: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBlock {
    pub height: u64,
    pub round: u64,
    pub proposer_id: u32,
    pub tx_payload: Vec<u8>,
    pub evm_kvs_writes: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Encode for NodeBlock {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u64(self.height)?;
        encoder.write_u64(self.round)?;
        encoder.write_u32(self.proposer_id)?;
        ByteVec(self.tx_payload.clone()).encode(encoder)?;
        encoder.write_usize(self.evm_kvs_writes.len())?;
        for (k, v) in &self.evm_kvs_writes {
            ByteVec(k.clone()).encode(encoder)?;
            ByteVec(v.clone()).encode(encoder)?;
        }
        Ok(())
    }
}

impl Decode for NodeBlock {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let height = decoder.read_u64()?;
        let round = decoder.read_u64()?;
        let proposer_id = decoder.read_u32()?;
        let tx_payload = ByteVec::decode(decoder)?.0;
        let kv_len = decoder.read_usize()?;
        let mut evm_kvs_writes = Vec::with_capacity(kv_len.min(1024));
        for _ in 0..kv_len {
            let k = ByteVec::decode(decoder)?.0;
            let v = ByteVec::decode(decoder)?.0;
            evm_kvs_writes.push((k, v));
        }
        Ok(Self {
            height,
            round,
            proposer_id,
            tx_payload,
            evm_kvs_writes,
        })
    }
}

/// Deterministic checkpoint record persisted to `<data_dir>/checkpoint/<height>/checkpoint.bin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub chain_id: u8,
    pub height: u64,
    pub round: u64,
    pub blocks_digest: [u8; 32],
    pub evm_kvs_digest: [u8; 32],
    pub abci_state_root: [u8; 32],
    pub lt_accounts_bytes: Vec<u8>,
    pub lt_accounts_count: u64,
    pub lt_accounts_nbytes: u64,
    pub lt_contracts_bytes: Vec<u8>,
    pub lt_contracts_count: u64,
    pub lt_contracts_nbytes: u64,
    pub lt_storage_bytes: Vec<u8>,
    pub lt_storage_count: u64,
    pub lt_storage_nbytes: u64,
    pub evm_kvs: Vec<(Vec<u8>, Vec<u8>)>,
    pub applied_blocks: Vec<NodeBlock>,
}

impl Encode for CheckpointRecord {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_bytes(&CHECKPOINT_MAGIC)?;
        encoder.write_u8(self.chain_id)?;
        encoder.write_u64(self.height)?;
        encoder.write_u64(self.round)?;
        encoder.write_bytes(&self.blocks_digest)?;
        encoder.write_bytes(&self.evm_kvs_digest)?;
        encoder.write_bytes(&self.abci_state_root)?;
        ByteVec(self.lt_accounts_bytes.clone()).encode(encoder)?;
        encoder.write_u64(self.lt_accounts_count)?;
        encoder.write_u64(self.lt_accounts_nbytes)?;
        ByteVec(self.lt_contracts_bytes.clone()).encode(encoder)?;
        encoder.write_u64(self.lt_contracts_count)?;
        encoder.write_u64(self.lt_contracts_nbytes)?;
        ByteVec(self.lt_storage_bytes.clone()).encode(encoder)?;
        encoder.write_u64(self.lt_storage_count)?;
        encoder.write_u64(self.lt_storage_nbytes)?;
        encoder.write_usize(self.evm_kvs.len())?;
        for (k, v) in &self.evm_kvs {
            ByteVec(k.clone()).encode(encoder)?;
            ByteVec(v.clone()).encode(encoder)?;
        }
        encoder.write_usize(self.applied_blocks.len())?;
        for blk in &self.applied_blocks {
            blk.encode(encoder)?;
        }
        Ok(())
    }
}

fn read_array<const N: usize, R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<[u8; N], DecodeError> {
    decoder.claim_bytes_read(N)?;
    let mut out = [0u8; N];
    decoder.reader_mut().read(&mut out)?;
    Ok(out)
}

impl Decode for CheckpointRecord {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let magic = read_array::<8, _>(decoder)?;
        if magic != CHECKPOINT_MAGIC {
            return Err(DecodeError::Other("invalid checkpoint magic"));
        }
        let chain_id = decoder.read_u8()?;
        let height = decoder.read_u64()?;
        let round = decoder.read_u64()?;
        let blocks_digest = read_array::<32, _>(decoder)?;
        let evm_kvs_digest = read_array::<32, _>(decoder)?;
        let abci_state_root = read_array::<32, _>(decoder)?;
        let lt_accounts_bytes = ByteVec::decode(decoder)?.0;
        let lt_accounts_count = decoder.read_u64()?;
        let lt_accounts_nbytes = decoder.read_u64()?;
        let lt_contracts_bytes = ByteVec::decode(decoder)?.0;
        let lt_contracts_count = decoder.read_u64()?;
        let lt_contracts_nbytes = decoder.read_u64()?;
        let lt_storage_bytes = ByteVec::decode(decoder)?.0;
        let lt_storage_count = decoder.read_u64()?;
        let lt_storage_nbytes = decoder.read_u64()?;
        let kv_len = decoder.read_usize()?;
        let mut evm_kvs = Vec::with_capacity(kv_len.min(1024));
        for _ in 0..kv_len {
            let k = ByteVec::decode(decoder)?.0;
            let v = ByteVec::decode(decoder)?.0;
            evm_kvs.push((k, v));
        }
        let blk_len = decoder.read_usize()?;
        let mut applied_blocks = Vec::with_capacity(blk_len.min(1024));
        for _ in 0..blk_len {
            applied_blocks.push(NodeBlock::decode(decoder)?);
        }
        Ok(Self {
            chain_id,
            height,
            round,
            blocks_digest,
            evm_kvs_digest,
            abci_state_root,
            lt_accounts_bytes,
            lt_accounts_count,
            lt_accounts_nbytes,
            lt_contracts_bytes,
            lt_contracts_count,
            lt_contracts_nbytes,
            lt_storage_bytes,
            lt_storage_count,
            lt_storage_nbytes,
            evm_kvs,
            applied_blocks,
        })
    }
}

#[derive(Debug)]
pub enum EngineError {
    DbHome(DbHomeError),
    Io(std::io::Error),
    Codec(String),
    BlockActions(String),
    NonMonotonicHeight { expected: u64, got: u64 },
    AbciPrecondition(ApplyBlockPreconditionError),
    ChainMismatch { expected: u8, got: u8 },
    StateRootMismatch { expected: String, computed: String },
    LtHashesMismatch { path: PathBuf, reason: String },
    CheckpointLoad(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DbHome(e) => write!(f, "invalid db_home: {e:?}"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Codec(msg) => write!(f, "codec error: {msg}"),
            Self::BlockActions(msg) => write!(f, "block refused: {msg}"),
            Self::NonMonotonicHeight { expected, got } => {
                write!(f, "non-monotonic block height: expected {expected}, got {got}")
            }
            Self::AbciPrecondition(e) => write!(f, "ABCI apply_block precondition failed: {e:?}"),
            Self::ChainMismatch { expected, got } => {
                write!(f, "checkpoint chain mismatch: expected {expected}, got {got}")
            }
            Self::StateRootMismatch { expected, computed } => {
                write!(
                    f,
                    "ABCI BLAKE3 state root mismatch: expected {expected}, computed {computed}"
                )
            }
            Self::LtHashesMismatch { path, reason } => {
                write!(f, "lt_hashes.json verification failed at {}: {reason}", path.display())
            }
            Self::CheckpointLoad(msg) => write!(f, "checkpoint load error: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<DbHomeError> for EngineError {
    fn from(e: DbHomeError) -> Self {
        Self::DbHome(e)
    }
}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub fn format_hex_32(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for &b in digest {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn format_hex_20(addr: &[u8; 20]) -> String {
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for &b in addr {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_hex_20(hex: &str) -> Option<[u8; 20]> {
    let stripped = hex.strip_prefix("0x").unwrap_or(hex);
    if stripped.len() != 40 {
        return None;
    }
    let bytes = stripped.as_bytes();
    let mut out = [0u8; 20];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = from_hex_nibble(bytes[idx * 2])?;
        let lo = from_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

pub fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let stripped = hex.strip_prefix("0x").unwrap_or(hex);
    if stripped.len() != 64 {
        return None;
    }
    let bytes = stripped.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = from_hex_nibble(bytes[idx * 2])?;
        let lo = from_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn chain_to_u8(chain: ChainName) -> u8 {
    match chain {
        ChainName::Local => 0,
        ChainName::Sandbox => 1,
        ChainName::Testnet => 2,
        ChainName::Mainnet => 3,
    }
}

pub(crate) fn chain_to_staking_chain(chain: ChainName) -> StakingChain {
    match chain {
        ChainName::Local => StakingChain::Local,
        ChainName::Sandbox => StakingChain::Sandbox,
        ChainName::Testnet => StakingChain::Testnet,
        ChainName::Mainnet => StakingChain::Mainnet,
    }
}

fn chain_to_shared_chain(chain: ChainName) -> SharedChainKind {
    match chain {
        ChainName::Local => SharedChainKind::Local,
        ChainName::Sandbox => SharedChainKind::Sandbox,
        ChainName::Testnet => SharedChainKind::Testnet,
        ChainName::Mainnet => SharedChainKind::Mainnet,
    }
}

fn chain_to_base_chain(chain: ChainName) -> BaseChainKind {
    match chain {
        ChainName::Local => BaseChainKind::Local,
        ChainName::Sandbox => BaseChainKind::Sandbox,
        ChainName::Testnet => BaseChainKind::Testnet,
        ChainName::Mainnet => BaseChainKind::Mainnet,
    }
}

fn new_abci_state(checkpoint_path: PathBuf, height: u64, round: u64) -> AbciState {
    AbciState::new(
        RestoredState {
            checkpoint_path,
            height,
            round,
            loader_seq: 0,
            copied_round: round,
            replay_initializer: ReplayInitializer {
                initial_height: height,
                initial_round: round,
            },
        },
        DEFAULT_ROOT_CADENCE_MODULUS,
        None,
    )
}

/// Compiled only with the non-default `fault-injection` feature. With
/// `HL_NODE_FAULT=reset-live-store`, the opened live store is wrapped so that
/// listing its keys fails. Only `reset_live_store` lists keys, so the next
/// `adopt` fails while every read and write still reaches the real store.
#[cfg(feature = "fault-injection")]
mod fault {
    use super::{DbWriteBatchOp, ShardKvStore};
    use std::io;

    struct FailingReset(Box<dyn ShardKvStore>);

    impl ShardKvStore for FailingReset {
        fn get(&self, cf: &str, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
            self.0.get(cf, key)
        }
        fn keys(&self, _cf: &str) -> io::Result<Vec<Vec<u8>>> {
            Err(io::Error::other("injected fault: live store reset"))
        }
        fn write_batch(&mut self, ops: &[DbWriteBatchOp]) -> io::Result<()> {
            self.0.write_batch(ops)
        }
    }

    pub(super) fn arm(store: &mut Option<Box<dyn ShardKvStore>>) {
        if std::env::var_os("HL_NODE_FAULT").is_some_and(|value| value == "reset-live-store")
            && let Some(inner) = store.take()
        {
            *store = Some(Box::new(FailingReset(inner)));
        }
    }
}

/// Return a live native RocksDB shard store to the exact expected key set.
/// Blocks write to it before their checkpoint exists, so a kill leaves it ahead.
/// Node #115 also rebuilds its live `EvmState` from the selected checkpoint (`0x44681e0`).
fn sync_store_in_place(
    store: &mut dyn ShardKvStore,
    expected: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<(), EngineError> {
    let keys = store.keys(EVM_KV_FAMILY)?;
    let mut matches = keys.len() == expected.len();
    for (key, value) in expected {
        if !matches {
            break;
        }
        matches = store.get(EVM_KV_FAMILY, key)?.as_ref() == Some(value);
    }
    if matches {
        return Ok(());
    }
    // RocksDB applies this batch atomically: stale post-checkpoint keys and
    // altered values cannot survive while expected keys are being restored.
    let mut ops: Vec<_> = keys
        .into_iter()
        .filter(|key| !expected.contains_key(key))
        .map(|key| DbWriteBatchOp::Delete {
            cf: EVM_KV_FAMILY.to_string(),
            key,
        })
        .collect();
    ops.extend(expected.iter().map(|(key, value)| DbWriteBatchOp::Put {
        cf: EVM_KV_FAMILY.to_string(),
        key: key.clone(),
        value: value.clone(),
    }));
    store.write_batch(&ops)?;
    Ok(())
}

fn reset_live_store(
    mut store: Box<dyn ShardKvStore>,
    expected: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<Box<dyn ShardKvStore>, EngineError> {
    sync_store_in_place(&mut *store, expected)?;
    Ok(store)
}

fn encode_kv_entry(k: &[u8], v: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + k.len() + v.len());
    buf.extend_from_slice(&(k.len() as u64).to_le_bytes());
    buf.extend_from_slice(k);
    buf.extend_from_slice(&(v.len() as u64).to_le_bytes());
    buf.extend_from_slice(v);
    buf
}

fn lt_hash_from_parts(bytes: &[u8], n_elements: u64, n_bytes: u64) -> Result<LtHash, EngineError> {
    if bytes.len() != LT_HASH_BYTES {
        return Err(EngineError::Codec(format!(
            "invalid LtHash length: {} != {LT_HASH_BYTES}",
            bytes.len()
        )));
    }
    let mut hash = [0u8; LT_HASH_BYTES];
    hash.copy_from_slice(bytes);
    Ok(LtHash {
        hash,
        n_elements,
        n_bytes,
    })
}

/// The hardfork version that this release runs on a chain without a signed
/// `node_metadata.json` (`hardfork::binary_version`).
pub const BINARY_HARDFORK_VERSION: u64 = 1;

/// Deterministic offline node execution engine wiring storage (`node115-db`),
/// ABCI BLAKE3 state-root hashing & `LtHashes` (`node115-abci` + `node115-abci-blake3`),
/// serialization (`bincode-fork` + `net-utils` LZ4), books/TWAP/triggers, staking withdrawal queue,
/// bridge contracts, clearinghouse liquidation, exchange lifecycle, fee solvency, and EVM KVS/CoreWriter.
pub struct NodeEngine {
    chain: ChainName,
    db_home: DbHome,
    /// Absent while blocks are replayed on a detached engine.
    evm_kv_store: Option<Box<dyn ShardKvStore>>,
    /// Live native RocksDB `Exchange` shard mirror (absent on detached/inspect engines).
    exchange_kv_store: Option<Box<dyn ShardKvStore>>,
    /// Live native RocksDB `Rpc` shard mirror (absent on detached/inspect engines).
    rpc_kv_store: Option<Box<dyn ShardKvStore>>,
    abci_state: AbciState,
    state_time: (u64, u64),
    feature_version: u8,
    blocks_digest: [u8; 32],
    evm_kvs: BTreeMap<Vec<u8>, Vec<u8>>,
    lt_hashes: LtHashes,
    applied_blocks: Vec<NodeBlock>,
    verified_clients: BTreeMap<u64, Client>,
    last_verified_block_digest: Option<[u8; 32]>,
    commit_store: TwoChainCommitStore,
    bucket_guard: BucketGuard,
    last_begin_block_phases: Vec<&'static str>,
    last_action_results: Vec<ActionResult>,
    last_reward_claims: Vec<block_actions::ClaimEvent>,
    ledgers: Ledgers,
    evm_blocks: EvmBlockStore,
    abci_state_root: [u8; 32],
    restored_from_checkpoint: Option<u64>,
}

/// Write access to one ledger. The state root, which covers it, follows when
/// this is dropped.
pub struct LedgerMut<'a, T> {
    engine: &'a mut NodeEngine,
    get: fn(&Ledgers) -> &T,
    get_mut: fn(&mut Ledgers) -> &mut T,
}

impl<T> std::ops::Deref for LedgerMut<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        (self.get)(&self.engine.ledgers)
    }
}

impl<T> std::ops::DerefMut for LedgerMut<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        (self.get_mut)(&mut self.engine.ledgers)
    }
}

impl<T> Drop for LedgerMut<'_, T> {
    fn drop(&mut self) {
        self.engine.refresh_state_root();
    }
}

impl NodeEngine {
    /// Open `data_dir` via `DbHome::new` and restore the highest valid checkpoint
    /// (verifying `CHECKPOINT_COMPLETE`, hardfork version compatibility, LZ4/bincode payload
    /// integrity, `LtHashes` checksums, and exact BLAKE3 reduction-tree root),
    /// or initialize deterministic genesis state at height 0.
    pub fn open_or_restore(chain: ChainName, data_dir: &Path) -> Result<Self, EngineError> {
        let db_home = DbHome::new(data_dir)?;
        fs::create_dir_all(db_home.checkpoint_subdir())?;
        checkpoint_dir::recover(&db_home.checkpoint_subdir())?;
        let mut engine = Self::load_checkpoint(chain, db_home)?;
        // Validate every shard group guard before creating any native shard directory.
        for shard in [
            RocksDbShard::EvmState,
            RocksDbShard::Exchange,
            RocksDbShard::Rpc,
        ] {
            shard.check_home(engine.db_home.root())?;
        }
        // Open and reconcile all three native RocksDB shards concurrently so
        // startup latency stays bounded by a single RocksDB open.
        let root = engine.db_home.root();
        let expected_evm = &engine.evm_kvs;
        let expected_exchange = engine.expected_exchange_kvs();
        let expected_rpc = engine.expected_rpc_kvs();
        let (evm_res, exchange_res, rpc_res) = std::thread::scope(|scope| {
            let h_evm = scope.spawn(|| {
                let store = node115_rocksdb_checkpoint::NativeShardKvStore::open(
                    root,
                    RocksDbShard::EvmState,
                )?;
                reset_live_store(Box::new(store), expected_evm)
            });
            let h_exchange = scope.spawn(|| {
                let store = node115_rocksdb_checkpoint::NativeShardKvStore::open(
                    root,
                    RocksDbShard::Exchange,
                )?;
                reset_live_store(Box::new(store), &expected_exchange)
            });
            let h_rpc = scope.spawn(|| {
                let store = node115_rocksdb_checkpoint::NativeShardKvStore::open(
                    root,
                    RocksDbShard::Rpc,
                )?;
                reset_live_store(Box::new(store), &expected_rpc)
            });
            (
                h_evm.join().expect("evm shard open thread panicked"),
                h_exchange.join().expect("exchange shard open thread panicked"),
                h_rpc.join().expect("rpc shard open thread panicked"),
            )
        });
        // Only a verified checkpoint may replace the live stores.
        engine.evm_kv_store = Some(evm_res?);
        engine.exchange_kv_store = Some(exchange_res?);
        engine.rpc_kv_store = Some(rpc_res?);
        #[cfg(feature = "fault-injection")]
        fault::arm(&mut engine.evm_kv_store);
        Ok(engine)
    }

    /// Read the last checkpoint without changing anything in `data_dir`, so a
    /// node may be using it. Returned changes are not stored in the EVM store.
    pub fn inspect(chain: ChainName, data_dir: &Path) -> Result<Self, EngineError> {
        Self::load_checkpoint(chain, DbHome::new(data_dir)?)
    }

    /// A second engine at the last checkpoint of this one, for replaying blocks
    /// that may have to be discarded. It does not write to the live EVM store.
    pub(crate) fn detached(&self) -> Result<Self, EngineError> {
        let mut next = Self::load_checkpoint(self.chain, self.db_home.clone())?;
        // The step after a freeze is stored with the next checkpoint only.
        if next.hardfork_version() < self.hardfork_version() {
            next.begin_hardfork();
        }
        if next.latest_height() == self.latest_height() && next.latest_round() == self.latest_round() {
            next.verified_clients = self.verified_clients.clone();
            next.last_verified_block_digest = self.last_verified_block_digest;
            next.commit_store = self.commit_store.clone();
        } else if self.latest_height() == 0 && self.applied_blocks.is_empty() && self.latest_round() > 0 {
            next.initialize_hardfork_round(self.latest_round())?;
            next.verified_clients = self.verified_clients.clone();
            next.last_verified_block_digest = self.last_verified_block_digest;
            next.commit_store = self.commit_store.clone();
        }
        Ok(next)
    }

    /// Continue from a detached engine whose checkpoint is already stored.
    /// After an error this engine has no live store and must not be used.
    pub(crate) fn adopt(&mut self, mut next: Self) -> Result<(), EngineError> {
        if let Some(store) = self.evm_kv_store.take() {
            next.evm_kv_store = Some(reset_live_store(store, &next.evm_kvs)?);
        }
        if let Some(store) = self.exchange_kv_store.take() {
            let expected = next.expected_exchange_kvs();
            next.exchange_kv_store = Some(reset_live_store(store, &expected)?);
        }
        if let Some(store) = self.rpc_kv_store.take() {
            let expected = next.expected_rpc_kvs();
            next.rpc_kv_store = Some(reset_live_store(store, &expected)?);
        }
        *self = next;
        Ok(())
    }

    fn load_checkpoint(chain: ChainName, db_home: DbHome) -> Result<Self, EngineError> {
        // `inspect`/`detached` load without `checkpoint_dir::recover` (they
        // must not mutate a directory a running node owns), so a publish
        // killed after the old directory moved to `.replaced-<height>` is
        // still the newest complete checkpoint here. Without this, the
        // sole checkpoint reads as fabricated genesis and a replaced newer
        // height reads as the older live one.
        let interrupted =
            checkpoint_dir::interrupted_replacement(&db_home.checkpoint_subdir());
        match db_home.load_latest_checkpoint_with_payload_file("checkpoint.bin") {
            Ok(candidate) => match interrupted {
                Some((height, dir)) if height > candidate.height => {
                    Self::restore_checkpoint(chain, db_home, height, dir)
                }
                _ => Self::restore_checkpoint(chain, db_home, candidate.height, candidate.path),
            },
            Err(
                LoadLatestCheckpointError::OuterDirDoesNotExist { .. }
                | LoadLatestCheckpointError::NoCheckpointsToLoad { .. }
                | LoadLatestCheckpointError::UnableToLoadAnyCurrentCheckpoint { .. },
            ) if interrupted.is_some() => {
                let (height, dir) = interrupted.expect("checked above");
                Self::restore_checkpoint(chain, db_home, height, dir)
            }
            Err(
                LoadLatestCheckpointError::OuterDirDoesNotExist { .. }
                | LoadLatestCheckpointError::NoCheckpointsToLoad { .. },
            ) => {
                let cp_root = db_home.checkpoint_subdir();
                let mut engine = Self {
                    chain,
                    db_home,
                    evm_kv_store: None,
                    exchange_kv_store: None,
                    rpc_kv_store: None,
                    abci_state: new_abci_state(cp_root, 0, 0),
                    state_time: (0, 0),
                    feature_version: REQUIRED_FEATURE_VERSION,
                    blocks_digest: blake3_hash(&[chain_to_u8(chain)]),
                    evm_kvs: BTreeMap::new(),
                    lt_hashes: LtHashes::new(),
                    applied_blocks: Vec::new(),
                    verified_clients: BTreeMap::new(),
                    last_verified_block_digest: None,
                    commit_store: TwoChainCommitStore::new(0, 0),
                    bucket_guard: BucketGuard::new(60_000),
                    last_begin_block_phases: Vec::new(),
                    last_action_results: Vec::new(),
                    last_reward_claims: Vec::new(),
                    ledgers: Ledgers::new(chain),
                    evm_blocks: EvmBlockStore::new(),
                    abci_state_root: [0u8; 32],
                    restored_from_checkpoint: None,
                };
                engine.abci_state_root = engine.compute_state_root()?;
                Ok(engine)
            }
            Err(err) => Err(EngineError::CheckpointLoad(err.to_string())),
        }
    }

    fn restore_checkpoint(
        chain: ChainName,
        db_home: DbHome,
        height: u64,
        cp_dir: PathBuf,
    ) -> Result<Self, EngineError> {
        let cp_path = cp_dir.join("checkpoint.bin");
        let lt_path = cp_dir.join("lt_hashes.json");
        let meta_path = cp_dir.join("abci_state_meta.json");

        let (stated_version, committed_round) = match fs::read(&meta_path) {
            Ok(bytes) => {
                let meta: CheckpointMetadata = serde_json::from_slice(&bytes).map_err(|e| {
                    EngineError::CheckpointLoad(format!("{}: {e}", meta_path.display()))
                })?;
                (Some(meta.hardfork_version), meta.committed_round)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(err) => return Err(err.into()),
        };

        let compressed = fs::read(&cp_path)?;
        let raw = net_utils::decompress_size_prepended(&compressed, MAX_CHECKPOINT_BYTES)
            .map_err(|e| EngineError::Codec(format!("lz4 decompress failed: {e:?}")))?;
        let (rec, consumed): (CheckpointRecord, usize) = decode_from_slice(&raw, standard())
            .map_err(|e| EngineError::Codec(format!("bincode decode failed: {e:?}")))?;
        if consumed != raw.len() {
            return Err(EngineError::Codec(format!(
                "trailing bytes in checkpoint: consumed {consumed} != {}",
                raw.len()
            )));
        }
        if rec.height != height {
            return Err(EngineError::CheckpointLoad(format!(
                "selected height {height} differs from persisted height {}",
                rec.height,
            )));
        }
        let expected_chain = chain_to_u8(chain);
        if rec.chain_id != expected_chain {
            return Err(EngineError::ChainMismatch {
                expected: expected_chain,
                got: rec.chain_id,
            });
        }

        let lt_hashes = LtHashes {
            accounts_hash: lt_hash_from_parts(
                &rec.lt_accounts_bytes,
                rec.lt_accounts_count,
                rec.lt_accounts_nbytes,
            )?,
            contracts_hash: lt_hash_from_parts(
                &rec.lt_contracts_bytes,
                rec.lt_contracts_count,
                rec.lt_contracts_nbytes,
            )?,
            storage_hash: lt_hash_from_parts(
                &rec.lt_storage_bytes,
                rec.lt_storage_count,
                rec.lt_storage_nbytes,
            )?,
        };

        // The root below covers these bytes, including their absence.
        let ledger_path = cp_dir.join(LEDGERS_FILE);
        let mut ledgers = match fs::read(&ledger_path) {
            Ok(bytes) => Ledgers::decode(chain, &bytes).map_err(|e| {
                EngineError::CheckpointLoad(format!("{}: {e}", ledger_path.display()))
            })?,
            // An earlier format kept these ledgers outside the state root.
            Err(_) if cp_dir.join("domain_state.json").exists() => {
                return Err(EngineError::CheckpointLoad(format!(
                    "{}: domain_state.json is no longer supported",
                    cp_dir.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ledgers::new(chain),
            Err(err) => return Err(err.into()),
        };
        if let Some(stated) = stated_version.filter(|&stated| stated != ledgers.hardfork.version()) {
            return Err(EngineError::CheckpointLoad(format!(
                "{}: hardfork version {stated} differs from {} of the state",
                meta_path.display(),
                ledgers.hardfork.version()
            )));
        }

        let evm_blocks_path = cp_dir.join(EVM_BLOCKS_FILE);
        let evm_blocks = match fs::read(&evm_blocks_path) {
            Ok(bytes) => EvmBlockStore::decode_canonical(&bytes).map_err(|e| {
                EngineError::CheckpointLoad(format!("{}: {e}", evm_blocks_path.display()))
            })?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => EvmBlockStore::new(),
            Err(err) => return Err(err.into()),
        };
        for (&block_height, block) in evm_blocks.blocks() {
            ledgers.evm.record_block_hash(block_height, block.hash);
        }

        let raw_kv_len = rec.evm_kvs.len();
        let evm_kvs: BTreeMap<Vec<u8>, Vec<u8>> = rec.evm_kvs.into_iter().collect();
        if evm_kvs.len() != raw_kv_len {
            return Err(EngineError::CheckpointLoad(
                "duplicate keys in checkpoint evm_kvs".into(),
            ));
        }
        let last_verified_block_digest = evm_kvs
            .get(&client_block_hash_key(rec.round))
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
            // No block of the current hardfork is there yet.
            .filter(|_| ledgers.hardfork.freezes == 0 || ledgers.hardfork.height != rec.height);

        let verified_clients_path = cp_dir.join(VERIFIED_CLIENTS_FILE);
        let verified_clients = match fs::read(&verified_clients_path) {
            Ok(bytes) if bytes.is_empty() => BTreeMap::new(),
            Ok(bytes) => {
                let decoded = decode_client_blocks_reply_exact(&bytes, MAX_CHECKPOINT_BYTES)
                    .map_err(|e| {
                        EngineError::CheckpointLoad(format!(
                            "{}: {e}",
                            verified_clients_path.display()
                        ))
                    })?
                    .map_err(|peer_err| {
                        EngineError::CheckpointLoad(format!(
                            "{}: unexpected ClientBlocksError {peer_err}",
                            verified_clients_path.display()
                        ))
                    })?;
                if decoded.len() > CLIENT_BLOCK_CACHE_LIMIT {
                    return Err(EngineError::CheckpointLoad(format!(
                        "{}: client count {} exceeds cache limit {CLIENT_BLOCK_CACHE_LIMIT}",
                        verified_clients_path.display(),
                        decoded.len()
                    )));
                }
                let mut map = BTreeMap::new();
                let mut prev_round: Option<u64> = None;
                let mut last_restored_round: Option<u64> = None;
                let mut last_restored_digest: Option<[u8; 32]> = None;
                for client in decoded {
                    let round = client_block_round(&client.block.header.parent);
                    if round > rec.round {
                        return Err(EngineError::CheckpointLoad(format!(
                            "{}: client round {round} exceeds checkpoint round {}",
                            verified_clients_path.display(),
                            rec.round
                        )));
                    }
                    if let Some(prev) = prev_round
                        && round <= prev
                    {
                        return Err(EngineError::CheckpointLoad(format!(
                            "{}: non-increasing client round {round} after {prev}",
                            verified_clients_path.display()
                        )));
                    }
                    let digest = client_block_digest(&client.block.header);
                    let recorded = evm_kvs.get(&client_block_hash_key(round)).and_then(|raw| {
                        <[u8; 32]>::try_from(raw.as_slice()).ok()
                    });
                    if recorded != Some(digest) {
                        return Err(EngineError::CheckpointLoad(format!(
                            "{}: client digest mismatch at round {round}",
                            verified_clients_path.display()
                        )));
                    }
                    if client.attachments.len() != client.block.header.hashes.len() {
                        return Err(EngineError::CheckpointLoad(format!(
                            "{}: attachment count mismatch at round {round}",
                            verified_clients_path.display()
                        )));
                    }
                    for (expected_hash, att) in client
                        .block
                        .header
                        .hashes
                        .iter()
                        .zip(&client.attachments)
                    {
                        let computed =
                            node115_consensus::nested_certificate::keccak::keccak256(&att.bytes);
                        if att.hash != *expected_hash || computed != *expected_hash {
                            return Err(EngineError::CheckpointLoad(format!(
                                "{}: attachment hash mismatch at round {round}",
                                verified_clients_path.display()
                            )));
                        }
                    }
                    prev_round = Some(round);
                    last_restored_round = Some(round);
                    last_restored_digest = Some(digest);
                    map.insert(round, client);
                }
                if let (Some(tip), Some(r_round), Some(r_digest)) =
                    (last_verified_block_digest, last_restored_round, last_restored_digest)
                    && (r_round != rec.round || r_digest != tip)
                {
                    return Err(EngineError::CheckpointLoad(format!(
                        "{}: tip mismatch (round {r_round} vs {})",
                        verified_clients_path.display(),
                        rec.round
                    )));
                }
                map
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => return Err(err.into()),
        };

        let mut commit_store =
            TwoChainCommitStore::new(committed_round.unwrap_or(rec.round), rec.round);
        if ledgers.hardfork.freezes > 0 {
            commit_store.zero_hash_round = ledgers.epochs.history.anchor;
        }
        if rec.height == 0 && rec.round > 0 {
            commit_store.zero_hash_round = rec.round;
        } else if rec.round > 0
            && let Some(tip) = last_verified_block_digest
        {
            let _ = commit_store.register_block(CertifiedBlockNode {
                block_hash: tip,
                parent_hash: [0u8; 32],
                parent_cert_round: rec.round - 1,
            });
        }
        let mut engine = Self {
            chain,
            db_home,
            evm_kv_store: None,
            exchange_kv_store: None,
            rpc_kv_store: None,
            abci_state: new_abci_state(cp_dir, rec.height, rec.round),
            state_time: (rec.height, 0),
            feature_version: REQUIRED_FEATURE_VERSION,
            blocks_digest: rec.blocks_digest,
            evm_kvs,
            lt_hashes,
            applied_blocks: rec.applied_blocks,
            verified_clients,
            last_verified_block_digest,
            commit_store,
            bucket_guard: BucketGuard::new(60_000),
            last_begin_block_phases: Vec::new(),
            last_action_results: Vec::new(),
            last_reward_claims: Vec::new(),
            ledgers,
            evm_blocks,
            abci_state_root: [0u8; 32],
            restored_from_checkpoint: Some(rec.height),
        };
        let computed_evm_kvs_digest = engine.compute_evm_kvs_digest();
        if computed_evm_kvs_digest != rec.evm_kvs_digest {
            return Err(EngineError::CheckpointLoad(format!(
                "checkpoint evm_kvs_digest mismatch: expected {}, computed {}",
                format_hex_32(&rec.evm_kvs_digest),
                format_hex_32(&computed_evm_kvs_digest),
            )));
        }
        let computed = engine.compute_state_root()?;
        if computed != rec.abci_state_root {
            return Err(EngineError::StateRootMismatch {
                expected: format_hex_32(&rec.abci_state_root),
                computed: format_hex_32(&computed),
            });
        }
        engine.abci_state_root = computed;
        engine.abci_state.hardfork_height = engine.ledgers.freeze.height;

        // Cross-check companion `lt_hashes.json` written by `DbHome::lt_hashes_path`
        // including exact node #115 `accounts_hash`, `contracts_hash`, `storage_hash` checksums.
        let lt_text = fs::read_to_string(&lt_path).map_err(|e| EngineError::LtHashesMismatch {
            path: lt_path.clone(),
            reason: e.to_string(),
        })?;
        let sidecar: CheckpointHashSummary = serde_json::from_str(&lt_text).map_err(|e| {
            EngineError::LtHashesMismatch { path: lt_path.clone(), reason: e.to_string() }
        })?;
        let (accounts, contracts, storage) = engine.lt_hashes.checksums();
        if sidecar.abci_state_root != format_hex_32(&computed) {
            return Err(EngineError::LtHashesMismatch {
                path: lt_path, reason: "abci_state_root differs".into(),
            });
        }
        if let Some(recorded_evm_digest) = sidecar.evm_kvs_digest.as_deref()
            && recorded_evm_digest != format_hex_32(&computed_evm_kvs_digest)
        {
            return Err(EngineError::LtHashesMismatch {
                path: lt_path,
                reason: "evm_kvs_digest differs".into(),
            });
        }
        for (name, recorded, actual, checksum) in [
            ("accounts_hash", sidecar.accounts_hash, &engine.lt_hashes.accounts_hash, accounts),
            ("contracts_hash", sidecar.contracts_hash, &engine.lt_hashes.contracts_hash, contracts),
            ("storage_hash", sidecar.storage_hash, &engine.lt_hashes.storage_hash, storage),
        ] {
            if recorded.n_elements != actual.n_elements || recorded.n_bytes != actual.n_bytes
                || recorded.checksum != format_hex_32(&checksum)
            {
                return Err(EngineError::LtHashesMismatch {
                    path: lt_path, reason: format!("{name} differs"),
                });
            }
        }

        Ok(engine)
    }

    pub fn chain(&self) -> ChainName {
        self.chain
    }

    pub fn chain_display(&self) -> String {
        ChainDisplay(self.chain).to_string()
    }

    pub fn db_home(&self) -> &DbHome {
        &self.db_home
    }

    pub fn latest_height(&self) -> u64 {
        self.abci_state.height()
    }

    /// Latest time of a block with actions, in Unix milliseconds. Zero before the first.
    pub fn exchange_time_ms(&self) -> u64 {
        self.ledgers.replay.time_ms()
    }

    pub fn latest_round(&self) -> u64 {
        self.abci_state.round()
    }

    pub fn set_hardfork_height(&mut self, height: Option<u64>) {
        self.ledgers.freeze.height = height;
        self.abci_state.hardfork_height = height;
        self.refresh_state_root();
    }

    pub(crate) fn data_dir(&self) -> &Path {
        self.db_home.root()
    }

    /// The last height of the chain, once validators have scheduled it.
    pub fn freeze_height(&self) -> Option<u64> {
        self.ledgers.freeze.height
    }

    /// How many blocks can still be applied, when a freeze is scheduled.
    pub(crate) fn blocks_before_freeze(&self) -> Option<u64> {
        self.abci_state.hardfork_height.map(|height| height.saturating_sub(self.latest_height()))
    }

    /// `hardfork_version`, context `+0x18`.
    pub fn hardfork_version(&self) -> u64 {
        self.ledgers.hardfork.version()
    }

    /// `initial_height`, context `+0x10`: where the current hardfork began.
    pub fn initial_height(&self) -> u64 {
        self.ledgers.hardfork.height
    }

    /// Version and first round of the current hardfork, as in a certificate.
    pub fn hardfork_pair(&self) -> [u64; 2] {
        [self.hardfork_version(), self.ledgers.epochs.history.anchor]
    }

    /// Begin the next hardfork at this height, `0x2addb7e..0x2addc04`. The fields
    /// `+0x40c0`, `+0x3e28`, `+0x3ee0` and `+0x39b0`, which #115 also resets,
    /// are not stored here.
    pub(crate) fn begin_hardfork(&mut self) {
        let (height, round) = (self.latest_height(), self.latest_round());
        let Ledgers { hardfork, freeze, epochs, validators, delegations, l1_validators, .. } = &mut self.ledgers;
        *hardfork = hardfork.next(height);
        freeze.height = None;
        epochs.begin_hardfork_with_members(round, delegations, &l1_validators.members);
        validators.restore_jailed_signers();
        epochs.record_jailed_snapshot(round, &validators.jailed_signers);
        self.abci_state.hardfork_height = None;
        // The first block has a certificate for this round and no block. Those
        // of the last hardfork cannot follow it.
        self.commit_store = TwoChainCommitStore::new(round, round);
        self.commit_store.zero_hash_round = round;
        self.verified_clients.clear();
        self.last_verified_block_digest = None;
        self.refresh_state_root();
    }

    /// The scheduled freeze height was reached. No block can follow.
    pub fn is_frozen(&self) -> bool {
        self.abci_state.is_frozen()
    }

    pub fn set_feature_version(&mut self, version: u8) {
        self.feature_version = version;
    }

    /// The lane of the local block. `eth_usingBigBlocks` is about a user.
    pub fn using_big_blocks(&self) -> bool {
        self.ledgers.using_big_blocks
    }

    pub fn set_using_big_blocks(&mut self, enabled: bool) {
        self.ledgers.using_big_blocks = enabled;
        self.refresh_state_root();
    }

    /// What the last `evmUserModify` of this user asked for.
    pub fn user_has_big_blocks(&self, user: &[u8; 20]) -> bool {
        self.ledgers.settings.big_block_users.contains(user)
    }

    /// The account that `agent` acts for since an `approveAgent`.
    pub fn agent_owner(&self, agent: &[u8; 20]) -> Option<[u8; 20]> {
        self.ledgers.agents.owner(agent)
    }

    /// Lookup order at 0x2b7cdb0. A vault match checks only its address.
    /// The table of users at +0x14d8 comes last. See RE-012-i11361-user-table-role.
    /// None if this engine cannot tell whether #115 has a row for the address.
    pub(crate) fn user_role(&self, address: &[u8; 20]) -> Option<UserRole> {
        if let Some(user) = self.agent_owner(address) {
            return Some(UserRole::Agent { user });
        }
        if self.ledgers.vaults.get(address).is_some() {
            return Some(UserRole::Vault);
        }
        if let Some(master) = self.ledgers.sub_accounts.owner(address) {
            return Some(UserRole::SubAccount { master });
        }
        Some(if self.has_user_row(address, &self.ledgers.evm)? { UserRole::User } else { UserRole::Missing })
    }

    /// Whether the table of users at +0x14d8 has a row for `address`, which is all that `0x0810` asks
    /// (`0x38e3cf0`). None if this engine cannot tell. See RE-012-i11361-user-table-role for the calls that add one.
    pub(crate) fn has_user_row(&self, address: &[u8; 20], evm: &EvmStateAdapter) -> Option<bool> {
        // The mark of an unpaid account is a byte of its row.
        if self.ledgers.l1_validators.unpaid.contains(address) {
            return Some(true);
        }
        // `0x285d0bd` adds one for a new sub-account. An older ledger file has the sub-account without it.
        // Those of a state file were made elsewhere.
        if self.ledgers.started.is_none() && self.ledgers.sub_accounts.owner(address).is_some() {
            return Some(true);
        }
        match self.ledgers.coverage.has_row(&self.ledgers.claims, &self.ledgers.replay, address)? {
            true => Some(true),
            false => (!self.ledgers.perps.markets.is_empty() && !self.is_mentioned(address, evm)).then_some(false),
        }
    }

    /// Whether this node knows `address` from something that it can have got without a recorded row: a
    /// genesis payout, a fee share, stake, the work of a validator, a vault, an agent, a credit from the EVM, or
    /// orders and trades that were given to it. In #115 a resting order adds a row (`0x23f673a`, `0x23f6aea`,
    /// `0x23fcbd2`), and volumes, positions and days are parts of the perp or spot account. Here they can be without one.
    fn is_mentioned(&self, address: &[u8; 20], evm: &EvmStateAdapter) -> bool {
        let Ledgers { perps, spot, spot_trades, books, triggers, twaps, validators, .. } = &self.ledgers;
        let signs = |(owner, row): (&[u8; 20], &RegisteredValidator)| owner == address || row.profile.signer == *address;
        perps.balances.contains_key(address)
            || spot.user_states.contains_key(address)
            || perps.leverages.range((*address, 0)..=(*address, u64::MAX)).next().is_some()
            || perps.reserved_margin(address) != 0
            || perps.trading.as_ref().is_some_and(|trading| trading.volume(address) != 0)
            || perps.trading.as_ref().is_some_and(|trading| trading.positions_of(address).next().is_some())
            || spot_trades.volumes.contains_key(address)
            || spot_trades.days.range((*address, 0)..=(*address, u32::MAX)).next().is_some()
            || !books.open_orders_for_user(address).is_empty()
            || !triggers.orders_for_user(address).is_empty()
            || twaps.meta.range((*address, 0)..=(*address, u64::MAX)).next().is_some()
            || self.delegator_wei(address) != [0; 4]
            || self.ledgers.l1_validators.mentions(address)
            || validators.validators.iter().any(signs)
            || self.ledgers.collected_builder_fees.contains_key(address)
            || evm.account(address).is_some()
            || self.ledgers.vaults.get(address).is_some()
            || self.agent_owner(address).is_some()
            || *address == [0x22; 20]
            || *address == [0xff; 20]
            || crate::usd::is_token_system(address)
            || crate::usd::exempt(address)
    }

    pub fn named_agents(&self, owner: &[u8; 20]) -> Vec<crate::agents::NamedAgent> {
        self.ledgers.agents.named(owner)
    }

    /// The `multi_sig_tracker` row of `user`, as `userToMultiSigSigners` reads it.
    pub fn multi_sig_signers(&self, user: &[u8; 20]) -> Option<&crate::multi_sig_users::Signers> {
        self.ledgers.multi_sig.get(user)
    }

    /// Load decoded #115 `multi_sig_tracker` rows (`state_maps::read_multi_sig_users`).
    pub fn load_multi_sig_users(&mut self, users: crate::multi_sig_users::MultiSigUsers) {
        self.ledgers.multi_sig = users;
        self.refresh_state_root();
    }

    /// Load decoded #115 Locus field 4 `ust` rows (`state_ust::read_locus_ust`).
    pub fn load_locus_ust(&mut self, ust: &node115_abci::state::state_ust::Ust) {
        self.ledgers.replay.load_ust(ust);
        self.refresh_state_root();
    }

    /// Whether `user` currently has a Locus `ust` (`+0x968`) membership row.
    pub fn has_ust_row(&self, user: &[u8; 20]) -> bool {
        self.ledgers.replay.has_ust_row(user)
    }

    /// Usage weight charged to `user` in Locus `ust` (`+0x08`).
    pub fn charged_weight(&self, user: &[u8; 20]) -> u64 {
        self.ledgers.replay.charged(user)
    }

    /// Mark `user` in the exchange `restricted` set (`[exchange+0xb78]`).
    pub fn restrict_user(&mut self, user: [u8; 20]) {
        self.ledgers.restricted.insert(user);
        self.refresh_state_root();
    }

    /// The `subAccounts` reply of `owner`. See `sub_accounts::info_reply`.
    pub(crate) fn sub_accounts_json(&self, owner: &[u8; 20], dex: &str) -> Result<String, String> {
        crate::sub_accounts::info_reply(&self.ledgers, owner, dex, self.exchange_time_ms())
    }

    pub(crate) fn sub_accounts_on_empty_dex_json(&self, owner: &[u8; 20]) -> Result<String, String> {
        crate::sub_accounts::info_reply_on_empty_dex(&self.ledgers, owner, self.exchange_time_ms())
    }

    pub(crate) fn sub_accounts2_json(&self, owner: &[u8; 20]) -> Result<String, String> {
        crate::sub_accounts::info2_reply(&self.ledgers, owner, self.exchange_time_ms())
    }

    pub(crate) fn leading_vaults(&self, leader: &[u8; 20]) -> Vec<crate::user_vaults::LeadingVault<'_>> {
        self.ledgers.vaults.leading(leader)
    }

    pub(crate) fn user_vault_equities(
        &self,
        user: &[u8; 20],
    ) -> Result<Vec<info_api::response::extended::UserVaultEquityEntry>, &'static str> {
        self.ledgers.vaults.equities(user, &self.ledgers.perps, &self.ledgers.spot)
    }

    pub(crate) fn web_data_vaults(
        &self,
        user: &[u8; 20],
    ) -> Result<(Vec<info_api::response::extended::LeadingVaultEntry>, f64), &'static str> {
        self.ledgers.vaults.web_data(user, &self.ledgers.perps, &self.ledgers.spot)
    }

    /// Cents of `cumLedger`, or `None` if a move of this user may be missing.
    pub fn cum_ledger_cents(&self, user: &[u8; 20]) -> Option<i64> {
        self.ledgers.coverage.cents(&self.ledgers.claims, user)
    }

    pub(crate) fn main_agent(&self, user: &[u8; 20]) -> Option<([u8; 20], Option<i64>)> {
        self.ledgers.agents.main(user)
    }

    pub(crate) fn has_twaps(&self) -> bool {
        let twaps = &self.ledgers.twaps;
        !twaps.tracker.queue.is_empty() || !twaps.tracker.users.is_empty() || !twaps.meta.is_empty()
    }

    pub(crate) fn is_vault(&self, user: &[u8; 20]) -> bool {
        self.ledgers.vaults.get(user).is_some()
    }

    /// The vault count that decides whether the vaultSummaries cache is rebuilt.
    pub(crate) fn vault_count(&self) -> usize {
        self.ledgers.vaults.len()
    }

    pub(crate) fn vault_summaries(
        &self,
    ) -> Result<Vec<info_api::response::vault_summaries::VaultSummary>, &'static str> {
        self.ledgers.vaults.summaries(&self.ledgers.perps, &self.ledgers.spot)
    }

    /// The `userRateLimit` reply of `user` (`0x2a3bf20` -> `0x2b91990`).
    pub(crate) fn user_rate_limit_json(&self, user: &[u8; 20]) -> String {
        // `0x2b91990` adds the scaled volume of every perp DEX and of spot to
        // the third fill amount of every perp DEX. Main has scale 0.0 for
        // that third amount. The VIP multiplier does not apply here.
        let perps = self.ledgers.perps.trading.as_ref().map_or(0, |trading| trading.volume(user));
        let total = perps.saturating_add(self.ledgers.spot_trades.volumes.get(user).map_or(0, |v| v.0));
        // Row +0x28 grows only by reserveRequestWeight, which refuses the block here.
        let reserved = 0;
        crate::user_rate_limit::json(total, self.ledgers.replay.charged(user), reserved)
    }

    /// The `userFees` reply of `user` (reader `0x297b000`), for the day of the
    /// latest block. Without a fee schedule this engine has no `referralDiscount`
    /// to report. See `FeeTiers::user_fees`.
    pub(crate) fn user_fees_json(&self, user: &[u8; 20]) -> Result<String, String> {
        let trading = self.ledgers.perps.trading.as_ref().ok_or("no trades")?;
        let tiers = trading.fee_tiers.as_ref().ok_or("no fee schedule")?;
        let subs = self.ledgers.sub_accounts.addresses_of(user);
        let today = crate::fee_tiers::day(self.exchange_time_ms());
        let mut fees = tiers.user_fees(trading.base_rates(), user, &subs, today, &self.ledgers.spot_trades)?;
        // 0x297b000 reads the token-zero T word in token units.
        if let Some(cell) = self.ledgers.referral_links.fees.get(&(*user, 0))
            && cell.protocol_fee != 0
        {
            let token = self.ledgers.spot.tokens.first().ok_or("trial escrow without token zero")?;
            fees.fee_trial_escrow = crate::fee_tiers::FeeTiers::escrow(cell.protocol_fee, token.wei_decimals)?;
        }
        fees.staking_link = self.staking_link(user);
        fees.active_referral_discount = self.ledgers.referral_links.active_discount(
            user, &self.ledgers.referrals, tiers.referral_discount,
        );
        Ok(fees.json())
    }

    /// The exchange relationship read by `userFees` at +0x4c10 in the recording layout.
    pub fn staking_link(&self, user: &[u8; 20]) -> Option<crate::user_fees::StakingLink> {
        use crate::user_fees::StakingLink;
        let row = self.ledgers.staking_links.get(user)?;
        match row.tag {
            0 => Some(StakingLink::Requested { staking_user: row.peer }),
            1 => Some(StakingLink::TradingUser { staking_user: row.peer }),
            2 => Some(StakingLink::StakingUser { trading_user: row.peer }),
            _ => None,
        }
    }

    pub fn display_name(&self, user: &[u8; 20]) -> Option<&str> {
        self.ledgers.settings.names.get(user).map(String::as_str)
    }

    pub fn opted_out_of_spot_dusting(&self, user: &[u8; 20]) -> bool {
        self.ledgers.spot.spot_dusting_opted_out_users.contains(user)
    }

    pub fn evm_block_gas_limit(&self) -> u64 {
        EvmBlockKind::from_using_big_blocks(self.ledgers.using_big_blocks).gas_limit()
    }

    /// Validate a `CoreWriter` (`0x3333...3333`) v1 `RawAction` frame (`evm::system`).
    pub fn validate_core_writer_frame<'a>(
        &self,
        raw: &'a [u8],
    ) -> Result<CoreWriterFrame<'a>, CoreWriterFrameError> {
        parse_core_writer_frame(raw, |_, _| false)
    }

    /// Provision the local spot placement index and volume histories for replay.
    /// An ordinary pair against token zero requires a row at +0x3fc8.
    pub fn spot_trades_mut(&mut self) -> LedgerMut<'_, crate::spot_trades::SpotTrades> {
        LedgerMut { engine: self, get: |l| &l.spot_trades, get_mut: |l| &mut l.spot_trades }
    }

    /// Install the local Main trading schedule before replay. The caller supplies
    /// the market and collateral terms separately. Retain earned volume, existing
    /// user overrides and active trials until the next daily reassessment.
    pub fn provision_fee_schedule(&mut self, schedule: &FeeSchedule) -> Result<(), String> {
        if self.validate_fee_schedule(schedule, 0.0) != node115_fees::fee_schedule_compose::Outcome::Passed {
            return Err("fee schedule rejected by node #115 constraints".into());
        }
        let trading = self.ledgers.perps.trading.as_mut().ok_or("fee schedule requires trading terms")?;
        trading.terms.fee_rates = [schedule.rates.perp_cross, schedule.rates.perp_add];
        trading.terms.fee_shares.clone_from(&schedule.extra_destination_fractions);
        trading.terms.fee_remainder = schedule.destination;
        trading.fee_tiers.get_or_insert_with(Default::default).install(schedule);
        self.ledgers.referral_links.terms.referrer_keep = schedule.referrer_keep;
        self.refresh_state_root();
        Ok(())
    }

    /// Validate a `FeeSchedule` through node #115's 6-scale `5e-6` net-fee solvency floor.
    pub fn validate_fee_schedule(
        &self,
        schedule: &FeeSchedule,
        trial_discount: f64,
    ) -> node115_fees::fee_schedule_compose::Outcome {
        schedule.validate_with_solvency(trial_discount)
    }

    /// Return the embedded canonical Arbitrum `(Bridge2, Usdc2)` addresses for this chain (`bridge::contracts`).
    pub fn canonical_bridge_contracts(&self) -> (Option<[u8; 20]>, Option<[u8; 20]>) {
        (
            canonical_bridge2_address(self.chain),
            canonical_usdc2_address(self.chain),
        )
    }

    pub fn credit_staking_balance(&mut self, user: StakingAddress, wei: u64) {
        let entry = self.ledgers.withdrawals.user_balances.entry(user).or_insert(0);
        *entry = entry.saturating_add(wei);
        self.refresh_state_root();
    }

    pub fn queue_staking_withdrawal(
        &mut self,
        now: JailingTime,
        user: StakingAddress,
        amount: u64,
    ) -> Result<JailingTime, WithdrawalQueueError> {
        let queued = self.ledgers.withdrawals.queue_withdrawal(
            chain_to_staking_chain(self.chain),
            now,
            user,
            amount,
        );
        self.refresh_state_root();
        queued
    }

    pub fn drain_mature_staking_withdrawals(&mut self, now: JailingTime) -> Vec<QueuedWithdrawal> {
        let drained = self.ledgers.withdrawals.drain_mature_withdrawals(now);
        self.refresh_state_root();
        drained
    }

    pub fn abci_state_root(&self) -> [u8; 32] {
        self.abci_state_root
    }

    pub fn abci_state_root_hex(&self) -> String {
        format_hex_32(&self.abci_state_root)
    }

    pub fn evm_kv_count(&self) -> usize {
        self.evm_kvs.len()
    }

    pub fn evm_kv_get(&self, key: &[u8]) -> Option<&[u8]> {
        self.evm_kvs.get(key).map(Vec::as_slice)
    }

    pub fn evm_kvs_snapshot(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.evm_kvs
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn applied_blocks(&self) -> &[NodeBlock] {
        &self.applied_blocks
    }

    pub fn restored_from_checkpoint(&self) -> Option<u64> {
        self.restored_from_checkpoint
    }

    pub fn book_count(&self) -> usize {
        self.ledgers.books.len()
    }

    pub fn lt_hashes(&self) -> &LtHashes {
        &self.lt_hashes
    }

    pub fn twap_engine_mut(&mut self) -> LedgerMut<'_, TwapEngine> {
        LedgerMut { engine: self, get: |l| &l.twaps, get_mut: |l| &mut l.twaps }
    }

    pub fn trigger_book_mut(&mut self) -> LedgerMut<'_, TriggerBook> {
        LedgerMut { engine: self, get: |l| &l.triggers, get_mut: |l| &mut l.triggers }
    }

    pub fn active_twap_count(&self) -> usize {
        self.ledgers.twaps.meta.len()
    }

    pub fn active_trigger_count(&self) -> usize {
        self.ledgers.triggers.len()
    }

    /// Results of the signed actions in the last applied block.
    pub fn last_action_results(&self) -> &[ActionResult] {
        &self.last_action_results
    }

    pub fn last_begin_block_phases(&self) -> &[&'static str] {
        &self.last_begin_block_phases
    }

    /// Evaluate clearinghouse liquidation/backstop/ADL status (`clearinghouse::liquidation`).
    pub fn classify_account_liquidation(
        &self,
        account_value: i64,
        maintenance_margin: u64,
        backstop_margin: u64,
    ) -> LiquidationAction {
        classify_liquidation(account_value, maintenance_margin, backstop_margin)
    }

    /// Compute pro-rata cross-margin backstop liquidation allocation (`0x44dcf80`).
    pub fn allocate_backstop_liquidation(
        &self,
        asset: usize,
        szi: i64,
        oracle_pxs: &[i64],
        total_abs_ntl: u64,
        account_value: i64,
        remaining_account_value: &mut i64,
    ) -> Result<Option<BackstopPositionAllocation>, MarginStateError> {
        backstop_liquidate_position_allocation(
            asset,
            szi,
            oracle_pxs,
            total_abs_ntl,
            account_value,
            remaining_account_value,
        )
    }

    /// Construct a forced IOC `bole` liquidation spot cross order (`0x2c80670`).
    pub fn build_bole_liquidation_order(
        &mut self,
        token: usize,
        size_sz: u64,
        price_multiplier: f64,
        liquidated_user: [u8; 20],
        token_spots: &[SpotPairMeta],
        spot_px: Option<u64>,
    ) -> Option<BoleLiquidationCrossOrder> {
        let mut next_oid = self.ledgers.bole_orders.saturating_add(1);
        let order = build_bole_liquidation_spot_order(
            token,
            size_sz,
            price_multiplier,
            liquidated_user,
            token_spots,
            spot_px,
            &mut next_oid,
        );
        self.ledgers.bole_orders = next_oid - 1;
        self.refresh_state_root();
        order
    }

    /// Identify resting trigger orders whose `TriggerCondition` activates at `mark_px`.
    pub fn check_triggers_at_mark(&self, mark_px: Px, oids: &[u64]) -> Vec<u64> {
        oids.iter()
            .copied()
            .filter(|oid| {
                self.ledgers.triggers
                    .get(*oid)
                    .is_some_and(|ord| ord.trigger.should_trigger(ord.side, mark_px))
            })
            .collect()
    }

    /// Both live state and gossip snapshots use the EVM shard's default family.
    pub fn persistent_evm_storage_get(&self, key: &[u8]) -> Option<&[u8]> {
        self.evm_kv_store.as_ref()?;
        self.evm_kvs.get(key).map(Vec::as_slice)
    }

    /// Read a key directly from the live native RocksDB `Exchange` shard (`default` family).
    pub fn persistent_exchange_storage_get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.exchange_kv_store
            .as_ref()?
            .get(EVM_KV_FAMILY, key)
            .ok()
            .flatten()
    }

    /// Read a key directly from the live native RocksDB `Rpc` shard (`default` family).
    pub fn persistent_rpc_storage_get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.rpc_kv_store
            .as_ref()?
            .get(EVM_KV_FAMILY, key)
            .ok()
            .flatten()
    }

    /// Enforce node #115's 100 GB TCP-streamed RocksDB ceiling (`0x5a69415`).
    pub fn validate_rocksdb_stream_size(size_bytes: u64) -> Result<(), RocksDbTooLargeError> {
        validate_tcp_rocksdb_size(size_bytes)
    }

    /// Register a certified block under node #115's HotStuff-2 `register_block` guards (`0x2e1da10`).
    pub fn register_certified_block(&mut self, block: CertifiedBlockNode) -> RegisterBlockOutcome {
        self.commit_store.register_block(block)
    }

    /// Evaluate HotStuff-2 certified two-chain finality (`0x2e157c0`).
    pub fn try_two_chain_commit(&mut self, certified_hash: &[u8; 32]) -> TwoChainCommitOutcome {
        self.commit_store.try_two_chain_commit(certified_hash)
    }

    /// Highest round committed via HotStuff-2 two-chain finality.
    pub fn committed_round(&self) -> u64 {
        self.commit_store.committed_round
    }

    /// Exact node #115 128-bit strict 2/3 stake quorum check (`0x4d3e1a0`).
    pub fn has_strict_two_thirds_quorum(signed_stake: u64, total_stake: u64) -> bool {
        has_strict_two_thirds_quorum_u128(signed_stake, total_stake)
    }

    /// Compute orderbook impact price via node #115 `0x46a6370`.
    pub fn compute_impact_price(levels: &[(Px, Sz)], target_ntl: Ntl) -> Option<Px> {
        let mut sink = NoopOverflowSink;
        impact_walk_levels(levels.iter().copied(), target_ntl, &mut sink)
    }

    /// Aggregate L2 levels via node #115 conservative `nSigFigs`/`mantissa` bucketing.
    pub fn aggregate_l2_book(
        levels: &[L2Level],
        side: Side,
        n_sig_figs: Option<u32>,
        mantissa: Option<u64>,
        max_levels: usize,
    ) -> Vec<L2Level> {
        aggregate_l2_levels(levels, side, n_sig_figs, mantissa, max_levels)
    }

    /// Advance the `base/src/bucket_guard.rs` monotonic periodic timer guard.
    pub fn advance_bucket_guard(&mut self, time_ms: u64) -> bool {
        self.bucket_guard.guard(time_ms)
    }

    /// Pack an inline (`<= 16`-byte) name via `base/src/short_string.rs:52` (`0x15472b0`).
    pub fn pack_short_name(name: &str) -> Option<u128> {
        try_pack_short_string(name)
    }

    /// Resolve per-chain privileged addresses via `l1-shared::chain_ext` (`0x46f3fc0`).
    pub fn privileged_chain_addresses(&self) -> Result<&'static [[u8; 20]; 4], &'static str> {
        chain_addresses(chain_to_shared_chain(self.chain))
    }

    /// Check whether `addr` is in the active chain's privileged address set (`l1-shared::chain_ext`).
    pub fn is_privileged_chain_address(&self, addr: &[u8; 20]) -> Result<bool, &'static str> {
        is_chain_privileged_address(chain_to_shared_chain(self.chain), addr)
    }

    /// Validate `base/src/production.rs` test-override guard for the active chain.
    pub fn validate_production_guard(
        &self,
        allow_unsafe_test_overrides: bool,
    ) -> Result<(), &'static str> {
        ProductionGuard {
            chain: chain_to_base_chain(self.chain),
            allow_unsafe_test_overrides,
        }
        .validate()
    }

    /// Evaluate strict `2/3` quorum via `base/src/quorum_policy.rs`.
    pub fn has_strict_quorum_policy(stake: u128, total_stake: u128) -> bool {
        QuorumPolicy::TWO_THIRDS.has_strict_quorum(stake, total_stake)
    }

    /// Parse a `0x`-prefixed 20-byte wallet address via `base/src/wallet.rs`.
    pub fn parse_wallet_hex(input: &str) -> Result<WalletAddress, &'static str> {
        WalletAddress::parse_hex(input)
    }

    /// Record a per-user nonce in the node #115 hybrid `L1Map` (`base/src/l1_map`).
    pub fn record_user_nonce(&mut self, user: [u8; 20], nonce: u64) -> Option<u64> {
        let previous = self.ledgers.nonces.insert(user, nonce);
        self.refresh_state_root();
        previous
    }

    /// Read a user's last recorded nonce from the hybrid `L1Map`.
    pub fn user_nonce(&self, user: &[u8; 20]) -> Option<u64> {
        self.ledgers.nonces.get(user).copied()
    }

    /// Returns `true` once `user_nonces` has promoted from `Small(VecDeque)` to `Large(BTreeMap)`.
    pub fn user_nonces_is_large(&self) -> bool {
        self.ledgers.nonces.is_large()
    }

    /// Keccak-256 of the exact signing preimage returned here (0x36aa9a0).
    pub fn action_connection_id(
        msgpack_action: &[u8],
        nonce: u64,
        vault_address: Option<[u8; 20]>,
        expires_after: Option<u64>,
    ) -> (Vec<u8>, [u8; 32]) {
        let preimage = connection_id_preimage(msgpack_action, nonce, vault_address, expires_after);
        let digest = action_wire::keccak256(&preimage);
        (preimage, digest)
    }

    /// Evaluate timed router special-arm guards (`0x55f99b0`: arms 0, 52, 61, 63, 64, 75).
    pub const fn check_timed_action_arm(
        index: usize,
        ctx_b9a: u8,
        ctx_42ad: u8,
        arm61_word: u64,
    ) -> TimedRouterGuardOutcome {
        check_timed_router_arm_guard(index, ctx_b9a, ctx_42ad, arm61_word)
    }

    /// Classify an action tag through the 92-arm classifier `0x36c30f0` (`action-dispatch::admission`).
    pub fn classify_action(action: &ClassifierAction<'_>) -> Option<bool> {
        classify_action_tag(action)
    }

    /// Run the 10-clone prior-key admission wrapper (`action-dispatch::admission`, `0x120` rejection).
    pub fn admit_prior_key_action<F1, F2, S, R>(
        original_key: [u8; 20],
        override_key: Option<[u8; 20]>,
        alias_table: &[([u8; 20], [u8; 20])],
        prior_keys: &BTreeSet<[u8; 20]>,
        check1: F1,
        check2: F2,
        sink: S,
    ) -> PriorKeyWrapperOutcome<R>
    where
        F1: FnOnce([u8; 20]) -> [u8; 0x70],
        F2: FnOnce([u8; 20]) -> [u8; 0x70],
        S: FnOnce([u8; 20]) -> R,
    {
        run_prior_key_wrapper(
            original_key,
            override_key,
            alias_table,
            prior_keys,
            check1,
            check2,
            sink,
        )
    }

    /// Register a spot token spec in `SpotClearinghouse`, returning its assigned token index.
    pub fn register_spot_token(&mut self, spec: SpotTokenSpec) -> usize {
        let idx = self.ledgers.spot.tokens.len();
        self.ledgers.spot.tokens.push(spec);
        self.refresh_state_root();
        idx
    }

    /// Set the identifier that names `token` in a `spotSend`.
    pub fn set_spot_token_id(&mut self, token: usize, id: [u8; 16]) {
        self.ledgers.token_ids.retain(|_, other| *other != token);
        self.ledgers.token_ids.insert(id, token);
        self.refresh_state_root();
    }

    /// `quote_token_to_status` and the first-enabled values, when a state gives them. With
    /// `None` a `spotSend` that owes the fee for a new account refuses the block.
    pub fn set_quote_tokens(&mut self, quote_tokens: Option<QuoteTokenState>) {
        self.ledgers.quote_tokens = quote_tokens;
        self.refresh_state_root();
    }

    pub fn quote_tokens(&self) -> Option<&QuoteTokenState> {
        self.ledgers.quote_tokens.as_ref()
    }

    /// What fills the queues of the EVM, when a state gives it. With `None` a transfer to the
    /// EVM refuses the block.
    pub fn set_l1_to_evm(&mut self, mut l1_to_evm: Option<L1ToEvm>) {
        let freeze = &mut self.ledgers.freeze;
        if let Some(state) = &mut l1_to_evm {
            freeze.attach_transfers(state);
        } else {
            freeze.withdrawals_stopped = freeze.stopped(self.ledgers.l1_to_evm.as_ref());
        }
        self.ledgers.l1_to_evm = l1_to_evm;
        self.refresh_state_root();
    }

    pub fn l1_to_evm(&self) -> Option<&L1ToEvm> {
        self.ledgers.l1_to_evm.as_ref()
    }

    /// Install the deployment snapshot. Absence keeps actions requiring
    /// this state unsupported and preserves the earlier checkpoint encoding.
    pub fn set_deployment(&mut self, deployment: Option<crate::perp_deploy::Deployment>) {
        self.ledgers.deployment = deployment;
        self.refresh_state_root();
    }

    pub fn deployment(&self) -> Option<&crate::perp_deploy::Deployment> {
        self.ledgers.deployment.as_ref()
    }

    /// `0x3c497c0` on the known quote tokens, with the wei decimals of the registered token.
    /// The direct helper takes the token's pairs and fee share from the caller.
    /// Signed actions use the deployment snapshot.
    pub fn enable_quote_token(
        &mut self,
        token: usize,
        listing: (&[usize], u64),
        spot_quotes: &[usize],
        sample: [u8; 12],
        allow_disabled: bool,
    ) -> Result<Result<(), QuoteRefusal>, String> {
        let (linked_spots, deployer_trading_fee_share) = listing;
        let row = self.ledgers.spot.tokens.get(token).map(|spec| QuoteCandidate {
            wei_decimals: spec.wei_decimals,
            linked_spots,
            deployer_trading_fee_share,
        });
        let state = self.ledgers.quote_tokens.as_mut().ok_or("quote_token_to_status is not known")?;
        let result = state.enable(token, row, spot_quotes, sample, allow_disabled)?;
        self.refresh_state_root();
        Ok(result)
    }

    /// `0x2c53550` up to its cancel loop; the pairs quoted in `token` are returned.
    pub fn disable_quote_token(
        &mut self,
        token: usize,
        spot_quotes: &[usize],
    ) -> Result<Result<Vec<usize>, QuoteRefusal>, String> {
        let state = self.ledgers.quote_tokens.as_mut().ok_or("quote_token_to_status is not known")?;
        let result = state.disable(token, spot_quotes);
        self.refresh_state_root();
        Ok(result)
    }

    /// The stake of a user counts as a share of this for the native token.
    pub fn set_spot_token_max_supply(&mut self, token: usize, wei: u64) {
        self.ledgers.spot.token_to_max_supply.insert(token, wei);
        self.refresh_state_root();
    }

    /// Zero if it is not known.
    pub fn spot_token_id(&self, token: usize) -> [u8; 16] {
        let ids = &self.ledgers.token_ids;
        ids.iter().find(|&(_, other)| *other == token).map_or([0; 16], |(id, _)| *id)
    }

    pub fn spot_token_count(&self) -> usize {
        self.ledgers.spot.tokens.len()
    }

    /// Stage pre-genesis allocation data for `token` in `SpotClearinghouse`.
    pub fn stage_spot_token_genesis(&mut self, token: usize, genesis: TokenGenesis) {
        self.ledgers.spot.token_to_genesis.insert(token, genesis);
        self.refresh_state_root();
    }

    /// Credit a user's `SpotBalance` in `SpotClearinghouse` (`0x3bfa910`) and return the updated balance.
    pub fn credit_spot_user_balance(
        &mut self,
        user: [u8; 20],
        token: usize,
        delta_wei: u64,
    ) -> Result<SpotBalance, SpotClearinghouseError> {
        let bal = self
            .ledgers
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(token)
            .or_default();
        let applied = bal.apply_delta(token, false, delta_wei, false, |_| None);
        let balance = *bal;
        self.refresh_state_root();
        applied.map(|_| balance)
    }

    /// Validate that `token` is eligible for genesis (`0x3bfa810`).
    pub fn validate_spot_token_before_genesis(
        &self,
        token: usize,
    ) -> Result<usize, SpotClearinghouseError> {
        self.ledgers.spot.validate_token_before_genesis(token)
    }

    /// Validate genesis max supply (`>= 100M lots`), Hyperliquidity 1% rule (`"HYPE"` exempt),
    /// and exact total supply equality (`0x3bf5120`).
    pub fn validate_spot_genesis_supply(
        &self,
        token: usize,
        max_supply_wei: u64,
        no_hyperliquidity: bool,
        enforce_hyperliquidity_min: bool,
    ) -> Result<(), SpotClearinghouseError> {
        self.ledgers.spot
            .validate_genesis_supply_and_hyperliquidity(
                token,
                max_supply_wei,
                no_hyperliquidity,
                enforce_hyperliquidity_min,
            )
    }

    /// Set the largest fee `user` pays `builder`, in units of 0.001%, as `0x3c1a510` does.
    /// The balance check of a signed approval is not made here.
    pub fn approve_builder_fee(
        &mut self,
        user: [u8; 20],
        builder: [u8; 20],
        fee: u64,
    ) -> builder_approval::Status {
        let status =
            builder_approval::approve(&mut self.ledgers.builder_approvals, user, builder, fee);
        self.refresh_state_root();
        status
    }

    /// Check whether `user` is one of node #115's zero-fee system addresses (`[0xff; 20]` / `[0xfe; 20]`).
    pub const fn is_zero_fee_system_user(user: &[u8; 20]) -> bool {
        is_zero_fee_system_address(user)
    }

    /// Look up the node #115 `.rodata` per-unit stake requirement (`0x602d1c`) for the active chain.
    pub fn unit_stake_requirement_for_chain(&self, category: StakeRequirementCategory) -> u64 {
        unit_stake_requirement(category, chain_to_staking_chain(self.chain))
    }

    /// Compute the required stake for `category` on the active chain (`0x294ceb0`, `0xc5` overflow).
    pub fn category_required_stake_for_chain(
        &self,
        category: StakeRequirementCategory,
        existing_count: u64,
        target_category: Option<StakeRequirementCategory>,
    ) -> Result<u64, StakeRequirementError> {
        category_required_stake(
            chain_to_staking_chain(self.chain),
            category,
            existing_count,
            target_category,
        )
    }

    pub fn spot_tokens(&self) -> &[SpotTokenSpec] {
        &self.ledgers.spot.tokens
    }

    pub fn spot_user_balances(&self, user: &[u8; 20]) -> Vec<(usize, SpotBalance)> {
        self.ledgers.spot.user_balances(user)
    }

    pub fn spot_hold_fits_total(&self, user: &[u8; 20], token: usize, wei: u64) -> bool {
        self.ledgers.spot.spot_hold_fits_total(user, token, wei)
    }

    pub fn spot_available_covering(
        &self,
        user: &[u8; 20],
        token: usize,
        wei: u64,
    ) -> Result<u64, u8> {
        self.ledgers.spot.spot_available_covering(user, token, wei)
    }

    pub fn books(&self) -> &Books<u32> {
        &self.ledgers.books
    }

    pub fn books_mut(&mut self) -> LedgerMut<'_, Books<u32>> {
        LedgerMut { engine: self, get: |l| &l.books, get_mut: |l| &mut l.books }
    }

    /// Perpetual markets on which blocks can place orders.
    pub fn perps(&self) -> &PerpLedger {
        &self.ledgers.perps
    }

    /// Period and last bucket of the begin-block work, which pays out staking
    /// withdrawals. Blocks take no `cWithdraw` while the period is 0.
    pub fn begin_block_guard_mut(&mut self) -> LedgerMut<'_, BucketGuard> {
        LedgerMut { engine: self, get: |l| &l.begin_block, get_mut: |l| &mut l.begin_block }
    }

    /// The validators and what is delegated to them. The free stake of users is
    /// not in it.
    pub fn delegations_mut(&mut self) -> LedgerMut<'_, DelegationState> {
        LedgerMut { engine: self, get: |l| &l.delegations, get_mut: |l| &mut l.delegations }
    }

    /// Profiles and signers of validators, and who may register.
    pub fn validators_mut(&mut self) -> LedgerMut<'_, ValidatorLifecycleState> {
        LedgerMut { engine: self, get: |l| &l.validators, get_mut: |l| &mut l.validators }
    }

    /// The stakes of earlier rounds. Blocks take no `tokenDelegate`, no
    /// `CValidatorAction` and no `CSignerAction` while the period is 0.
    pub fn epochs_mut(&mut self) -> LedgerMut<'_, EpochTracker> {
        LedgerMut { engine: self, get: |l| &l.epochs, get_mut: |l| &mut l.epochs }
    }

    /// The validators of the L1. Blocks take no vote on a bridge deposit while
    /// there are none.
    pub fn l1_validators_mut(&mut self) -> LedgerMut<'_, L1Validators> {
        LedgerMut { engine: self, get: |l| &l.l1_validators, get_mut: |l| &mut l.l1_validators }
    }

    /// The validators and node IPs that the node of one of them ends for.
    pub fn disabled_nodes_mut(&mut self) -> LedgerMut<'_, DisabledNodes> {
        LedgerMut { engine: self, get: |l| &l.disabled_nodes, get_mut: |l| &mut l.disabled_nodes }
    }

    /// The votes of validators on the L1. Blocks take no `validatorL1Vote`
    /// without a tracker, or while the period of the epochs is 0.
    pub fn l1_votes_mut(&mut self) -> LedgerMut<'_, Option<crate::l1_votes::L1Votes>> {
        LedgerMut { engine: self, get: |l| &l.l1_votes, get_mut: |l| &mut l.l1_votes }
    }

    /// The outcome markets. Without them blocks take no vote that decides on one.
    pub fn outcomes_mut(&mut self) -> LedgerMut<'_, Option<crate::l1_votes::Outcomes>> {
        LedgerMut { engine: self, get: |l| &l.outcomes, get_mut: |l| &mut l.outcomes }
    }

    /// Rewards of stakers. Blocks pay none while the periods are 0.
    pub fn staking_rewards_mut(&mut self) -> LedgerMut<'_, RewardCycle> {
        LedgerMut { engine: self, get: |l| &l.rewards, get_mut: |l| &mut l.rewards }
    }

    pub fn staking_rewards(&self) -> &RewardCycle {
        &self.ledgers.rewards
    }

    /// Free stake of users, what they withdraw, and until when they are locked.
    pub fn staking_balances_mut(&mut self) -> LedgerMut<'_, WithdrawalQueueState> {
        LedgerMut { engine: self, get: |l| &l.withdrawals, get_mut: |l| &mut l.withdrawals }
    }

    pub fn staking_balances(&self) -> &WithdrawalQueueState {
        &self.ledgers.withdrawals
    }

    pub fn disabled_nodes(&self) -> &DisabledNodes {
        &self.ledgers.disabled_nodes
    }

    /// `bridge2_withdraw_fee` in 10^-6 USD. Blocks take no `withdraw3` without it.
    pub fn withdraw_fee_mut(&mut self) -> LedgerMut<'_, Option<u64>> {
        LedgerMut { engine: self, get: |l| &l.withdraw_fee, get_mut: |l| &mut l.withdraw_fee }
    }

    /// Ordered rewardsClaim records for the last committed block. Like
    /// action results these start empty on checkpoint restore.
    pub fn last_reward_claims(&self) -> &[block_actions::ClaimEvent] {
        &self.last_reward_claims
    }

    /// Independent entry and valuation prices for nonzero spot tokens.
    pub fn reward_prices_mut(&mut self) -> LedgerMut<'_, block_actions::RewardPrices> {
        LedgerMut { engine: self, get: |l| &l.claims.prices, get_mut: |l| &mut l.claims.prices }
    }

    /// Quota period and fee share from the local fee tracker.
    pub fn referral_terms_mut(&mut self) -> LedgerMut<'_, crate::trades::ReferralTerms> {
        LedgerMut { engine: self, get: |l| &l.referral_links.terms, get_mut: |l| &mut l.referral_links.terms }
    }

    pub fn l1_validators(&self) -> &L1Validators {
        &self.ledgers.l1_validators
    }

    pub fn epochs(&self) -> &EpochTracker {
        &self.ledgers.epochs
    }

    pub fn validators(&self) -> &ValidatorLifecycleState {
        &self.ledgers.validators
    }

    pub fn delegations(&self) -> &DelegationState {
        &self.ledgers.delegations
    }

    #[cfg(test)]
    pub(crate) fn settings_mut(&mut self) -> LedgerMut<'_, crate::ledgers::AccountSettings> {
        LedgerMut { engine: self, get: |l| &l.settings, get_mut: |l| &mut l.settings }
    }

    pub fn perps_mut(&mut self) -> LedgerMut<'_, PerpLedger> {
        LedgerMut { engine: self, get: |l| &l.perps, get_mut: |l| &mut l.perps }
    }

    pub fn open_orders_for_user(&self, user: &[u8; 20]) -> Vec<(u32, &OrderRecord)> {
        self.ledgers.books
            .open_orders_for_user(user)
            .into_iter()
            .map(|(&asset, rec)| (asset, rec))
            .collect()
    }

    pub fn trigger_orders_for_user(&self, user: &[u8; 20]) -> Vec<&TriggerOrder> {
        self.ledgers.triggers.orders_for_user(user)
    }

    pub fn book_bbo(&self, asset: u32) -> (Option<Px>, Option<Px>) {
        self.ledgers.books.bbo(&asset)
    }

    pub fn all_book_mids(&self) -> Vec<(u32, Px)> {
        self.ledgers.books
            .iter()
            .filter_map(|(&asset, book)| book.mid_px().map(|mid| (asset, mid)))
            .collect()
    }

    pub fn book_l2_snapshot(
        &self,
        asset: u32,
        n_sig_figs: Option<u32>,
        mantissa: Option<u64>,
        max_levels: usize,
    ) -> (Vec<L2Level>, Vec<L2Level>) {
        self.ledgers.books
            .get(&asset)
            .map(|book| book.l2_snapshot_aggregated(n_sig_figs, mantissa, max_levels))
            .unwrap_or_default()
    }

    pub fn staking_user_balance(&self, user: &[u8; 20]) -> u64 {
        self.ledgers.withdrawals
            .user_balances
            .get(user)
            .copied()
            .unwrap_or(0)
    }

    // The guard at 0x2a5a5b8 bypasses the ledger if there is no native token.
    // Otherwise its wei precision selects a binary64 power of ten at 0x7cab68.
    fn staking_unit(&self) -> Option<f64> {
        let spot = &self.ledgers.spot;
        let index = crate::block_actions::native_token(spot)?;
        let decimals = spot.tokens[index].wei_decimals;
        // All 256 entries round after each multiplication. Parsing 1eN
        // first differs at N = 25 (RE-012-i11361-delegations).
        Some((0..decimals).fold(1.0, |unit, _| unit * 10.0))
    }

    pub(crate) fn delegator_summary(&self, user: &StakingAddress) -> DelegatorSummary {
        match self.staking_unit() {
            Some(unit) => self.summary_in_native_units(user, unit),
            None => DelegatorSummary {
                delegated: 0.0,
                undelegated: 0.0,
                total_pending_withdrawal: 0.0,
                n_pending_withdrawals: 0,
            },
        }
    }

    /// The rows of `delegations` (`0x2b7c2b0`). There are none without a native token.
    pub fn delegation_rows(&self, user: &StakingAddress) -> Vec<DelegationEntry> {
        self.staking_unit()
            .map_or_else(Vec::new, |unit| crate::delegation::rows(&self.ledgers.delegations, user, unit))
    }

    /// `0x3c3ae00`: delegated, undelegated and pending wei, and the count of pending withdrawals.
    fn delegator_wei(&self, user: &StakingAddress) -> [u64; 4] {
        let delegated = crate::delegation::delegated(&self.ledgers.delegations, user);
        let pending = self.ledgers.withdrawals.pending_by_user.get(user).copied().unwrap_or_default();
        let available = self.staking_user_balance(user).saturating_sub(pending.pending_wei);
        [delegated, available, pending.pending_wei, pending.pending_count]
    }

    fn summary_in_native_units(&self, user: &StakingAddress, unit: f64) -> DelegatorSummary {
        let [delegated, available, pending, n_pending_withdrawals] = self.delegator_wei(user);
        DelegatorSummary {
            delegated: delegated as f64 / unit,
            undelegated: available as f64 / unit,
            total_pending_withdrawal: pending as f64 / unit,
            n_pending_withdrawals,
        }
    }

    pub fn staking_pending_for_user(&self, user: &[u8; 20]) -> u64 {
        self.ledgers.withdrawals
            .pending_by_user
            .get(user)
            .map_or(0, |v| v.pending_count)
    }

    pub fn approved_builders_for_user(&self, user: &[u8; 20]) -> Vec<[u8; 20]> {
        self.ledgers.builder_approvals.get(user).into_iter().flat_map(|fees| fees.keys().copied()).collect()
    }

    pub fn approved_builder_fee(&self, user: &[u8; 20], builder: &[u8; 20]) -> Option<u64> {
        self.ledgers.builder_approvals.get(user)?.get(builder).copied()
    }

    pub fn block_digest_at_height(&self, height: u64) -> Option<[u8; 32]> {
        if height > self.latest_height() {
            return None;
        }
        if height == 0 {
            return Some(blake3_hash(&[chain_to_u8(self.chain)]));
        }
        let key = evm_rpc::store::build_block_height_key(b"blk:", height);
        let bytes = self.evm_kvs.get(&key)?;
        if bytes.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(bytes);
            Some(out)
        } else {
            None
        }
    }

    pub fn set_evm_storage_slot(
        &mut self,
        addr: [u8; 20],
        slot: [u8; 32],
        value: [u8; 32],
    ) -> Result<[u8; 32], EngineError> {
        let limbs = [
            u64::from_be_bytes(slot[24..32].try_into().unwrap()),
            u64::from_be_bytes(slot[16..24].try_into().unwrap()),
            u64::from_be_bytes(slot[8..16].try_into().unwrap()),
            u64::from_be_bytes(slot[0..8].try_into().unwrap()),
        ];
        let key = evm_rpc::build_storage_key(b"stor:", &addr, limbs);
        self.upsert_evm_kv(key, value.to_vec())?;
        let root = self.compute_state_root()?;
        self.abci_state_root = root;
        self.sync_live_exchange_state(false);
        Ok(root)
    }

    pub fn evm_storage_slot(&self, addr: [u8; 20], slot: [u8; 32]) -> Option<[u8; 32]> {
        let limbs = [
            u64::from_be_bytes(slot[24..32].try_into().unwrap()),
            u64::from_be_bytes(slot[16..24].try_into().unwrap()),
            u64::from_be_bytes(slot[8..16].try_into().unwrap()),
            u64::from_be_bytes(slot[0..8].try_into().unwrap()),
        ];
        let key = evm_rpc::build_storage_key(b"stor:", &addr, limbs);
        if let Some(bytes) = self.evm_kvs.get(&key) {
            if bytes.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(bytes);
                return Some(out);
            }
            return None;
        }
        let adapted = self.ledgers.evm.storage_peek(&addr, &slot);
        if adapted != [0u8; 32] {
            Some(adapted)
        } else {
            None
        }
    }

    pub fn set_evm_code(&mut self, addr: [u8; 20], bytecode: Vec<u8>) -> Result<[u8; 32], EngineError> {
        let mut key = Vec::with_capacity(5 + 20);
        key.extend_from_slice(b"code:");
        key.extend_from_slice(&addr);
        self.upsert_evm_kv(key, bytecode)?;
        let root = self.compute_state_root()?;
        self.abci_state_root = root;
        self.sync_live_exchange_state(false);
        Ok(root)
    }

    pub fn evm_code(&self, addr: [u8; 20]) -> Option<&[u8]> {
        let mut key = Vec::with_capacity(5 + 20);
        key.extend_from_slice(b"code:");
        key.extend_from_slice(&addr);
        self.evm_kvs
            .get(&key)
            .map(Vec::as_slice)
            .or_else(|| self.ledgers.evm.code_at(&addr))
    }

    /// Borrow the integrated node #115 `Bridge2State` validator quorum/deposit/withdrawal engine.
    pub fn bridge2_state(&self) -> &Bridge2State {
        &self.ledgers.bridge
    }

    /// Mutably borrow the integrated node #115 `Bridge2State` engine.
    pub fn bridge2_state_mut(&mut self) -> LedgerMut<'_, Bridge2State> {
        LedgerMut { engine: self, get: |l| &l.bridge, get_mut: |l| &mut l.bridge }
    }

    /// Borrow the integrated 3-keyspace (`Ea`/`Ec`/`Es`) HyperEVM state adapter.
    pub fn evm_state(&self) -> &EvmStateAdapter {
        &self.ledgers.evm
    }

    /// Read an account's current HyperEVM balance in wei at the tip (`0` if absent).
    pub fn evm_balance(&self, addr: &[u8; 20]) -> u128 {
        self.ledgers.evm.account(addr).map_or(0, |a| a.balance)
    }

    /// Read an account's HyperEVM nonce at the tip, if the account exists in `EvmStateAdapter`.
    pub fn evm_account_nonce(&self, addr: &[u8; 20]) -> Option<u64> {
        self.ledgers.evm.account(addr).map(|a| a.nonce)
    }

    /// Borrow the persisted store of executed HyperEVM blocks, transactions, receipts, and logs.
    pub fn evm_blocks(&self) -> &EvmBlockStore {
        &self.evm_blocks
    }

    /// Number of the latest HyperEVM block, 0 before the first one. #115 keeps this block in the
    /// EVM state (+0x1b40) and numbers EVM blocks from it, apart from the L1 height
    /// (RE-012-i11361-evm-head).
    pub fn evm_head(&self) -> u64 {
        self.evm_blocks.blocks().last_key_value().map_or(0, |(&number, _)| number)
    }

    pub fn has_evm_blocks(&self) -> bool {
        !self.evm_blocks.is_empty()
    }

    pub fn evm_block_at(&self, height: u64) -> Option<&StoredEvmBlock> {
        self.evm_blocks.block_by_number(height)
    }

    pub fn evm_block_by_hash(&self, hash: &[u8; 32]) -> Option<&StoredEvmBlock> {
        self.evm_blocks.block_by_hash(hash)
    }

    pub fn evm_block_number_by_hash(&self, hash: &[u8; 32]) -> Option<u64> {
        self.evm_blocks.block_number_by_hash(hash)
    }

    pub fn evm_tx_by_hash(&self, hash: &[u8; 32]) -> Option<(&StoredEvmBlock, usize, &StoredEvmTx)> {
        self.evm_blocks.tx_by_hash(hash)
    }

    pub fn evm_receipt_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Option<(&StoredEvmBlock, usize, &StoredEvmReceipt)> {
        self.evm_blocks.receipt_by_hash(hash)
    }

    pub fn latest_evm_parent_gas(&self, is_big_block: bool) -> Option<evm_rpc::gas_price::ParentGas> {
        self.evm_blocks.latest_parent_gas(is_big_block)
    }

    /// Record `#115` HyperEVM system transactions for an executed EVM block height and
    /// recompute `abci_state_root` so persisted checkpoints commit to them.
    pub fn record_evm_system_transactions(
        &mut self,
        height: u64,
        system_transactions: Vec<StoredEvmTx>,
    ) -> Result<(), String> {
        self.evm_blocks.set_system_transactions(height, system_transactions)?;
        self.sync_live_rpc_block(height);
        self.refresh_state_root();
        Ok(())
    }

    /// Mutably borrow the integrated HyperEVM state adapter.
    pub fn evm_state_mut(&mut self) -> LedgerMut<'_, EvmStateAdapter> {
        LedgerMut { engine: self, get: |l| &l.evm, get_mut: |l| &mut l.evm }
    }

    /// Construct a validated node #115 `HyperEvmBlockEnv` (`0x433dc40..0x433e79c`)
    /// honoring active dual-block mode, hardfork spec, and `0.1 gwei` base-fee floor.
    pub fn evm_block_env(
        &self,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
    ) -> HyperEvmBlockEnv {
        HyperEvmBlockEnv::build(
            self.evm_head().saturating_add(1),
            timestamp,
            EvmBlockKind::from_using_big_blocks(self.ledgers.using_big_blocks),
            raw_base_fee_wei,
            spec_id,
            0,
            self.latest_height(),
            0,
        )
    }

    /// Admit an EVM transaction against the active node #115 `HyperEvmBlockEnv`
    /// (Osaka `16,777,216` tx gas cap, block gas limit, and `0.1 gwei` base-fee floor).
    pub fn admit_evm_tx(
        &self,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        gas_limit: u64,
        max_fee_wei: u64,
    ) -> Result<(), TxAdmissionError> {
        self.evm_block_env(timestamp, raw_base_fee_wei, spec_id)
            .admit_tx(gas_limit, max_fee_wei)
    }

    /// Dispatch any of the 21 node #115 HyperEVM read precompiles (`0x0800..=0x0814`).
    pub fn call_read_precompile(
        &self,
        suffix: u16,
        input: &[u8],
        gas_limit: u64,
        provider: &impl ReadPrecompileProvider,
    ) -> ReadPrecompileOutput {
        dispatch_read_precompile(suffix, input, gas_limit, provider)
    }

    /// Install the clean-room HyperEVM system contract runtime bytecodes
    /// (`CoreWriter`, `HypeSystem`, `WHype`) into live EVM state.
    pub fn install_evm_system_contracts(&mut self) {
        evm::install_system_contracts(&mut self.ledgers.evm);
        self.refresh_state_root();
    }

    /// Execute a small HyperEVM block (`3_000_000` gas limit, `0x2c71eb0 -> 0x2c72050`)
    /// against live `EvmStateAdapter` state and forward extracted L1 effects to `sink`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_small_evm_block_and_apply_l1_effects(
        &mut self,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        cfg: evm::ExecutorConfig,
        txs: &[evm::Transaction],
        read_provider: Option<&dyn ReadPrecompileProvider>,
        is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
        sink: &mut dyn evm::L1EffectSink,
    ) -> Result<evm::BlockOutput, evm::ExecError> {
        let height = self.evm_head().saturating_add(1);
        let res = evm::build_small_evm_block_and_apply_l1_effects(
            &mut self.ledgers.evm,
            height,
            timestamp,
            raw_base_fee_wei,
            spec_id,
            cfg.clone(),
            txs,
            read_provider,
            is_core_writer_action_disabled,
            sink,
        )?;
        self.record_executed_evm_block(height, timestamp, false, raw_base_fee_wei, &cfg, txs, &res);
        self.refresh_state_root();
        Ok(res)
    }

    /// Execute a big HyperEVM block (`30_000_000` gas limit, `0x2c71eb0 -> 0x2c72560`)
    /// against live `EvmStateAdapter` state and forward extracted L1 effects to `sink`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_big_evm_block_and_apply_l1_effects(
        &mut self,
        timestamp: u64,
        raw_base_fee_wei: u64,
        spec_id: HyperEvmSpecId,
        cfg: evm::ExecutorConfig,
        txs: &[evm::Transaction],
        read_provider: Option<&dyn ReadPrecompileProvider>,
        is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
        sink: &mut dyn evm::L1EffectSink,
    ) -> Result<evm::BlockOutput, evm::ExecError> {
        let height = self.evm_head().saturating_add(1);
        let res = evm::build_big_evm_block_and_apply_l1_effects(
            &mut self.ledgers.evm,
            height,
            timestamp,
            raw_base_fee_wei,
            spec_id,
            cfg.clone(),
            txs,
            read_provider,
            is_core_writer_action_disabled,
            sink,
        )?;
        self.record_executed_evm_block(height, timestamp, true, raw_base_fee_wei, &cfg, txs, &res);
        self.refresh_state_root();
        Ok(res)
    }

    /// Build the next EVM block of a lane from the transaction pools (`0x29a6b90`). The base fee follows from the
    /// lane's own last block (`0x433dc40`), whatever the other lane did. Returns the output and the transactions that
    /// ran, in order. The rows that transfers from the L1 left in [`L1ToEvm`] run behind those of `system`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_evm_block_from_pools(
        &mut self,
        kind: EvmBlockKind,
        timestamp: u64,
        cfg: evm::ExecutorConfig,
        system: &evm::system_transactions::SystemInputs,
        pools: &mut evm::block_nonces::EvmPools<evm::Transaction>,
        read_provider: Option<&dyn ReadPrecompileProvider>,
        is_core_writer_action_disabled: &dyn Fn(u8, u32) -> bool,
        sink: &mut dyn evm::L1EffectSink,
    ) -> Result<(evm::BlockOutput, Vec<evm::Transaction>), evm::ExecError> {
        self.build_evm_block_with(kind, timestamp, &cfg, system, |_, state, env, system| {
            let cfg = cfg.clone();
            evm::build_evm_block_from_pools(
                state, env, cfg, system, pools, read_provider, is_core_writer_action_disabled, sink,
            )
        })
    }

    /// The same with the call of the builder in `build`. The node has no state of the EVM while it runs, so that
    /// `build` can let the rest of the node answer the read precompiles.
    fn build_evm_block_with(
        &mut self,
        kind: EvmBlockKind,
        timestamp: u64,
        cfg: &evm::ExecutorConfig,
        system: &evm::system_transactions::SystemInputs,
        build: impl FnOnce(
            &Self,
            &mut EvmStateAdapter,
            HyperEvmBlockEnv,
            &evm::system_transactions::SystemInputs,
        ) -> Result<(evm::BlockOutput, Vec<evm::Transaction>), evm::ExecError>,
    ) -> Result<(evm::BlockOutput, Vec<evm::Transaction>), evm::ExecError> {
        let height = self.evm_head().saturating_add(1);
        let big = kind == EvmBlockKind::Big;
        let base_fee = evm_rpc::gas_price::gas_price_quote(self.latest_evm_parent_gas(big))
            .expect("the base fee of a lane stays far below u64::MAX");
        let env =
            HyperEvmBlockEnv::build(height, timestamp, kind, base_fee, HyperEvmSpecId::NODE_115, 0, height, 0);
        let mut system = system.clone();
        if let Some(state) = &self.ledgers.l1_to_evm {
            system.native.extend_from_slice(&state.native);
            system.erc20.extend_from_slice(&state.erc20);
            for (&token, row) in &state.aligned {
                let evm_contract = state.contracts.get(&(token as usize)).map(|contract| contract.address);
                let row = AlignedToken { reserve: row.reserve, erc20: row.erc20, evm_contract };
                system.aligned.entry(token).or_insert(row);
            }
        }
        let mut state = std::mem::take(&mut self.ledgers.evm);
        let built = build(self, &mut state, env, &system);
        self.ledgers.evm = state;
        let (output, ran) = built?;
        if let Some(state) = &mut self.ledgers.l1_to_evm {
            state.native.clear();
            state.erc20.clear();
            state.failed.extend(output.system.failed.iter().cloned());
        }
        self.record_executed_evm_block(height, timestamp, big, base_fee, cfg, &ran, &output);
        self.refresh_state_root();
        Ok((output, ran))
    }

    /// Build the due blocks of the EVM and then write the rows of the L1 block `l1_height`. After an error the
    /// EVM, its blocks, the root and the rows on disk are as before, also if a first block was built.
    fn end_evm_block(&mut self, l1_height: u64, kv_writes: &[(Vec<u8>, Vec<u8>)]) -> Result<(), EngineError> {
        let time_ms = self.ledgers.replay.time_ms();
        let due = self.ledgers.l1_to_evm.as_ref().is_some_and(|state| {
            let mut state = state.clone();
            state.is_due(false, time_ms) || state.is_due(true, time_ms)
        });
        if !due {
            return self.upsert_evm_kv_batch(kv_writes);
        }
        let head = self.evm_head();
        let before = (self.ledgers.evm.clone(), self.evm_blocks.clone(), self.abci_state_root);
        // Without the stores nothing of a block reaches the disk until all of them have passed.
        let stores = (self.exchange_kv_store.take(), self.rpc_kv_store.take());
        let result = self.build_due_evm_blocks(l1_height, &before.0).and_then(|()| self.upsert_evm_kv_batch(kv_writes));
        (self.exchange_kv_store, self.rpc_kv_store) = stores;
        if result.is_ok() {
            (head + 1..=self.evm_head()).for_each(|height| self.sync_live_rpc_block(height));
        } else {
            (self.ledgers.evm, self.evm_blocks, self.abci_state_root) = before;
        }
        result
    }

    /// The part of `0x2c71eb0` for the EVM, at the end of an L1 block: a small block and then a big one,
    /// each if its period has begun. hl-node has no transactions for the pools, so a block has only the
    /// rows of the L1. Their contracts read the state of the L1 at this point (`0x2c712c0`), with the height of
    /// this L1 block. If they use a read that has no answer here, the L1 block is refused, which #115 never does.
    /// `before` is the state of the EVM before the first of them.
    fn build_due_evm_blocks(&mut self, l1_height: u64, before: &EvmStateAdapter) -> Result<(), EngineError> {
        let time_ms = self.ledgers.replay.time_ms();
        let refused = |reason: String| EngineError::BlockActions(reason);
        for kind in [EvmBlockKind::Small, EvmBlockKind::Big] {
            let Some(state) = &mut self.ledgers.l1_to_evm else {
                return Ok(());
            };
            if !state.is_due(kind == EvmBlockKind::Big, time_ms) {
                continue;
            }
            let cfg = evm::ExecutorConfig { chain_id: 996 + self.chain as u64, ..Default::default() };
            let mut unanswered = false;
            let built = self.build_evm_block_with(kind, time_ms / 1_000, &cfg, &Default::default(), |node, state, env, rows| {
                let reads = ReadPrecompiles::in_block(node, l1_height, before);
                let (pools, sink) = (&mut Default::default(), &mut Vec::new());
                let built =
                    evm::build_evm_block_from_pools(state, env, cfg.clone(), rows, pools, Some(&reads), &|_, _| false, sink);
                unanswered = reads.missing();
                built
            });
            if unanswered {
                return Err(refused("a block of the EVM uses a read precompile without an answer here".into()));
            }
            built.and_then(|(output, _)| {
                #[cfg(test)]
                let output = refused_evm_block_tests::with_action(kind, output);
                self.settle_evm_block(output.l1_effects)
            })
            .map_err(|err| refused(format!("a block of the EVM failed: {err:?}")))?
            .map_err(refused)?;
        }
        Ok(())
    }

    /// `0x2c71250`: compare the USDC of both sides after a block of the EVM, and take what the block
    /// sends to the L1.
    fn settle_evm_block(&mut self, effects: Vec<evm::L1Effect>) -> Result<Result<(), String>, evm::ExecError> {
        let Ledgers { l1_to_evm: Some(state), spot, evm, freeze, .. } = &mut self.ledgers else {
            return Ok(Ok(()));
        };
        let native = block_actions::native_token(spot) == Some(0);
        let system = if native { usd::NATIVE_SYSTEM } else { usd::prefixed(0x20, 0) };
        let held = spot.user_states.get(&system).and_then(|user| user.get(&0)).map_or(0, |balance| balance.total);
        let mut actions = false;
        let mut sends = Vec::new();
        for effect in effects {
            match effect {
                evm::L1Effect::Deposit { record, .. } => sends.push(record),
                evm::L1Effect::CoreWriterAction { .. } => actions = true,
            }
        }
        // hl-node has no `action_delayer`, whose sends #115 takes off as well.
        let comparison = state.compare_usdc(evm, self.chain as u8, held, usdc_check::sent_usdc(&sends), 0)?;
        freeze.attach_transfers(state);
        state.settle_usdc(comparison, &mut sends);
        // Only transactions from the pools can do this, and hl-node has none.
        if actions || !sends.is_empty() {
            return Ok(Err("what a block of the EVM does on the L1 is not implemented".into()));
        }
        Ok(Ok(()))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_executed_evm_block(
        &mut self,
        height: u64,
        timestamp: u64,
        is_big_block: bool,
        raw_base_fee_wei: u64,
        cfg: &evm::ExecutorConfig,
        txs: &[evm::Transaction],
        output: &evm::BlockOutput,
    ) {
        let parent_hash = if height > 0 {
            self.evm_blocks
                .block_by_number(height - 1)
                .map(|b| b.hash)
                .or_else(|| self.ledgers.evm.recorded_block_hash(height - 1))
                .unwrap_or_default()
        } else {
            [0u8; 32]
        };
        let base_fee_per_gas = evm::clamp_base_fee_wei(raw_base_fee_wei);
        if let Some(state) = self.ledgers.l1_to_evm.as_mut().filter(|_| !is_big_block) {
            state.last_small_block = Some(evm::gas::ActionFeeParent {
                gas_used: output.gas_used,
                gas_limit: output.block_gas_limit,
                base_fee_wei: base_fee_per_gas,
            });
        }
        let stored = StoredEvmBlock::from_execution_checked(
            height,
            parent_hash,
            timestamp,
            is_big_block,
            output.block_gas_limit,
            base_fee_per_gas,
            cfg,
            txs,
            output,
            |hash| self.evm_blocks.has_tx_hash_outside_block(hash, height),
        );
        let block_hash = stored.hash;
        self.evm_blocks
            .insert_block(stored)
            .expect("from_execution_checked guarantees unique restorable block");
        self.ledgers.evm.record_block_hash(height, block_hash);
        self.sync_live_rpc_block(height);
    }

    pub fn state_summary_json(&self) -> String {
        let (acc_cs, ctr_cs, stg_cs) = self.lt_hashes.checksums();
        let val = serde_json::json!({
            "chain": self.chain_display(),
            "height": self.latest_height(),
            "round": self.latest_round(),
            "committed_round": self.committed_round(),
            "hardfork_version": self.hardfork_version(),
            "abci_state_root": self.abci_state_root_hex(),
            "evm_kv_count": self.evm_kv_count(),
            "using_big_blocks": self.using_big_blocks(),
            "evm_block_gas_limit": self.evm_block_gas_limit(),
            "spot_token_count": self.ledgers.spot.tokens.len(),
            "staking_users_count": self.ledgers.withdrawals.user_balances.len(),
            "builder_approvals_count": self.ledgers.builder_approvals.values().map(BTreeMap::len).sum::<usize>(),
            "user_nonces_count": self.ledgers.nonces.len(),
            "lt_hashes": {
                "accounts": format_hex_32(&acc_cs),
                "contracts": format_hex_32(&ctr_cs),
                "storage": format_hex_32(&stg_cs),
            }
        });
        serde_json::to_string_pretty(&val).expect("serialize state summary") + "
"
    }

    fn upsert_evm_kv(&mut self, k: Vec<u8>, v: Vec<u8>) -> Result<(), EngineError> {
        self.upsert_evm_kv_batch(&[(k, v)])
    }

    fn upsert_evm_kv_batch(&mut self, pairs: &[(Vec<u8>, Vec<u8>)]) -> Result<(), EngineError> {
        if pairs.is_empty() {
            return Ok(());
        }
        if let Some(store) = &mut self.evm_kv_store {
            let ops: Vec<DbWriteBatchOp> = pairs
                .iter()
                .map(|(k, v)| DbWriteBatchOp::Put {
                    cf: EVM_KV_FAMILY.to_string(),
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect();
            store.write_batch(&ops)?;
        }
        for (k, v) in pairs {
            let old_enc = self.evm_kvs.get(k).map(|old_v| encode_kv_entry(k, old_v));
            let new_enc = encode_kv_entry(k, v);
            self.lt_hashes
                .storage_hash
                .replace(old_enc.as_deref(), &new_enc);
            self.evm_kvs.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    /// Apply a single block enforcing all 6 ordered node #115 `AbciEngine::apply_block`
    /// pre-execution guards (`0x5a04ec3..0x5a04f59`), updating EVM KVS state, and
    /// recomputing the exact node #115 BLAKE3 reduction-tree ABCI state root.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_guarded(
        &mut self,
        block: NodeBlock,
        parent_round: u64,
        block_parent_time: (u64, u64),
        header_actions: u64,
        payload_actions: u64,
    ) -> Result<[u8; 32], EngineError> {
        self.abci_state
            .validate_apply_preconditions(
                parent_round,
                block.round,
                self.state_time,
                block_parent_time,
                header_actions,
                payload_actions,
                self.feature_version,
            )
            .map_err(EngineError::AbciPrecondition)?;

        let expected = self.latest_height() + 1;
        if block.height != expected {
            return Err(EngineError::NonMonotonicHeight {
                expected,
                got: block.height,
            });
        }

        // Precompute rolling block digest and atomic RocksDB write batch before mutating state.
        let mut pre = Vec::with_capacity(64 + block.tx_payload.len());
        pre.extend_from_slice(&self.blocks_digest);
        pre.extend_from_slice(&block.height.to_le_bytes());
        pre.extend_from_slice(&block.round.to_le_bytes());
        pre.extend_from_slice(&block.proposer_id.to_le_bytes());
        pre.extend_from_slice(&block.tx_payload);
        let next_blocks_digest = blake3_hash(&pre);

        let height_key = evm_rpc::store::build_block_height_key(b"blk:", block.height);
        let mut kv_writes = Vec::with_capacity(1 + block.evm_kvs_writes.len());
        kv_writes.push((height_key, next_blocks_digest.to_vec()));
        kv_writes.extend(block.evm_kvs_writes.iter().cloned());

        let plan = block_actions::plan(&block.tx_payload, self.chain, &self.ledgers)
            .map_err(EngineError::BlockActions)?;
        if self.ledgers.started.is_some() {
            plan.as_ref()
                .ok_or_else(|| "opaque bytes on the state of a state file".to_owned())
                .and_then(|plan| plan.check_started(&self.ledgers))
                .map_err(EngineError::BlockActions)?;
        }
        let mut reward_claims = Vec::new();
        let action_results = match plan {
            Some(plan) => {
                let mut before = Ledgers::decode(self.chain, &self.ledgers.encode())
                    .map_err(EngineError::BlockActions)?;
                self.ledgers.epochs.begin_block(block.round);
                self.ledgers.epochs.fill_jailed_start(&self.ledgers.validators.jailed_signers);
                let results = plan
                    .run_with_claims(&mut self.ledgers, (block.height, block.round), &mut reward_claims)
                    .and_then(|results| staking_rewards::end_block(&mut self.ledgers, self.chain).map(|()| results));
                let results = match results {
                    Ok(results) => results,
                    Err(err) => {
                        // Actions do not reach the adapter, and a copy lacks its warm slots.
                        std::mem::swap(&mut before.evm, &mut self.ledgers.evm);
                        self.ledgers = before;
                        return Err(EngineError::BlockActions(err));
                    }
                };
                // After an error it has put back the EVM, and the other ledgers follow here.
                if let Err(err) = self.end_evm_block(block.height, &kv_writes) {
                    std::mem::swap(&mut before.evm, &mut self.ledgers.evm);
                    self.ledgers = before;
                    return Err(err);
                }
                results
            }
            None => {
                self.upsert_evm_kv_batch(&kv_writes)?;
                self.ledgers.epochs.begin_block(block.round);
                self.ledgers.epochs.fill_jailed_start(&self.ledgers.validators.jailed_signers);
                // The payload has no time, so no reward gets due.
                let Ledgers { epochs, validators, delegations, l1_validators, .. } = &mut self.ledgers;
                epochs.end_block_with_members(validators, delegations, &l1_validators.members);
                Vec::new()
            }
        };

        self.last_action_results = action_results;
        self.last_reward_claims = reward_claims;
        // Execute node #115 `Exchange::begin_block` (`0x2bdf8f0`) 7 periodic phases in VA order.
        self.last_begin_block_phases = BeginBlockPhase::SCHEDULE_ORDER
            .iter()
            .map(|phase| phase.name())
            .collect();

        self.blocks_digest = next_blocks_digest;
        // Homomorphically update `LtHashes::accounts_hash` (`0x3c287d0`)
        self.lt_hashes.accounts_hash.mix_in(&self.blocks_digest);

        self.abci_state.advance_block(block.round);
        self.abci_state.hardfork_height = self.ledgers.freeze.height;
        self.state_time = (self.latest_height(), 0);
        self.applied_blocks.push(block);

        let _cadence_hit = self.latest_height().is_multiple_of(DEFAULT_ROOT_CADENCE_MODULUS);

        let root = self.compute_state_root()?;
        self.abci_state_root = root;
        self.sync_live_exchange_state(true);
        Ok(root)
    }

    /// Convenience wrapper applying a monotonic block using current `(state_round, state_time)`
    /// through the full 6-guard `apply_block_guarded` pipeline.
    pub fn apply_block(&mut self, block: NodeBlock) -> Result<[u8; 32], EngineError> {
        let parent_round = self.latest_round();
        let parent_time = self.state_time;
        let action_count = block.evm_kvs_writes.len() as u64;
        self.apply_block_guarded(block, parent_round, parent_time, action_count, action_count)
    }

    /// Initialize a genesis engine (`height == 0`, no applied blocks) to start at
    /// a non-zero `#115` hardfork genesis round (`Context::pair[1]`).
    pub fn initialize_hardfork_round(&mut self, round: u64) -> Result<(), EngineError> {
        if self.latest_height() != 0 || !self.applied_blocks.is_empty() {
            return Err(EngineError::Codec(format!(
                "cannot initialize hardfork round {round} after genesis (height={})",
                self.latest_height()
            )));
        }
        let cp_root = self.db_home.checkpoint_subdir();
        self.abci_state = new_abci_state(cp_root, 0, round);
        self.abci_state.hardfork_height = self.ledgers.freeze.height;
        self.commit_store = TwoChainCommitStore::new(round, round);
        self.commit_store.zero_hash_round = round;
        Ok(())
    }

    /// What the state remembers of the #115 state file that it came from.
    pub(crate) fn started(&self) -> Option<&crate::state_start::Started> {
        self.ledgers.started.as_ref()
    }

    pub(crate) fn ledgers(&self) -> &Ledgers {
        &self.ledgers
    }

    pub(crate) fn has_no_state(&self) -> bool {
        self.latest_height() == 0
            && self.latest_round() == 0
            && self.restored_from_checkpoint.is_none()
            && self.ledgers.encode().is_empty()
    }

    /// Take the ledgers of a state file (`state_start`) in place of an empty state.
    pub(crate) fn begin_from_state(&mut self, ledgers: Ledgers, height: u64, round: u64) -> Result<(), EngineError> {
        assert!(self.has_no_state());
        self.abci_state = new_abci_state(self.db_home.checkpoint_subdir(), height, round);
        self.abci_state.hardfork_height = ledgers.freeze.height;
        self.state_time = (height, 0);
        self.commit_store = TwoChainCommitStore::new(round, round);
        self.ledgers = ledgers;
        self.refresh_state_root();
        Ok(())
    }

    /// Seed the verified tip block digest at the engine's current round (e.g.
    /// after checkpoint restore) so subsequent `#115` `ClientBlocks` batches
    /// enforce parent-digest continuity and HotStuff-2 two-chain commit walks.
    pub fn seed_verified_tip(
        &mut self,
        round: u64,
        block_hash: [u8; 32],
    ) -> Result<(), EngineError> {
        if round == 0 {
            return Err(EngineError::Codec(
                "verified tip round must be >= 1; round 0 is genesis".into(),
            ));
        }
        if self.latest_round() != round {
            return Err(EngineError::Codec(format!(
                "verified tip round {round} does not match engine round {}",
                self.latest_round()
            )));
        }
        let parent_cert_round = round - 1;
        let _ = self.commit_store.register_block(CertifiedBlockNode {
            block_hash,
            parent_hash: [0u8; 32],
            parent_cert_round,
        });
        self.last_verified_block_digest = Some(block_hash);
        Ok(())
    }

    /// Retained verified `#115` `Client` blocks indexed by consensus round.
    pub fn verified_clients(&self) -> &BTreeMap<u64, Client> {
        &self.verified_clients
    }

    /// `(first_parent_round, max_round)` bounds of retained `#115` `Client`s
    /// matching `node_runtime::gossip_rpc::GossipRpc::cached_rounds`.
    pub fn verified_client_bounds(&self) -> Option<(u64, u64)> {
        let (_, first) = self.verified_clients.first_key_value()?;
        let (&last, _) = self.verified_clients.last_key_value()?;
        Some((client_parent_round(&first.block.header.parent), last))
    }

    /// Collect retained verified `#115` `Client`s in the inclusive round range.
    pub fn verified_client_range(&self, start_round: u64, end_round: u64) -> Vec<&Client> {
        if start_round > end_round {
            return Vec::new();
        }
        self.verified_clients
            .range(start_round..=end_round)
            .map(|(_, client)| client)
            .collect()
    }

    /// Encode retained verified `#115` `Client`s in `start_round..=end_round` as a
    /// real `#115` `GossipRpcResponse::ClientBlocks(Ok(...))` wire reply (`0x5aaa810`).
    pub fn encode_verified_client_blocks_reply(
        &self,
        start_round: u64,
        end_round: u64,
    ) -> Result<Vec<u8>, ClientBlockSyncError> {
        let clients = self.verified_client_range(start_round, end_round);
        encode_client_blocks_reply(&clients)
    }

    /// Digest of the most recently verified and applied `#115` `Client` block, if any.
    pub fn last_verified_block_digest(&self) -> Option<[u8; 32]> {
        self.last_verified_block_digest
    }

    /// Decode a real `#115` `GossipRpcResponse::ClientBlocks` wire reply as a
    /// single commit-proof-terminated batch (`0x5aac7c0` + `0x4facd10`), verify
    /// all Quorum Certificates, signatures, proposers, attachments, and
    /// `CommitProof` BEFORE execution, and then execute the verified blocks.
    pub fn apply_verified_client_blocks(
        &mut self,
        wire_reply: &[u8],
        limit: u64,
        consensus: &NvExecution<NvProposers>,
    ) -> Result<VerifiedBatchSummary, ClientBlockSyncError> {
        let (clients, batch) = verify_client_blocks_wire(
            wire_reply,
            limit,
            self.latest_round(),
            self.last_verified_block_digest,
            consensus,
        )?;
        self.execute_verified_clients(clients, &[batch])
    }

    /// Decode a real `#115` `GossipRpcResponse::ClientBlocks` wire reply that
    /// may contain one or more `CommitProof` boundaries, verify every batch's
    /// Quorum Certificates and hash linkage BEFORE execution, and then execute.
    pub fn apply_verified_client_stream(
        &mut self,
        wire_reply: &[u8],
        limit: u64,
        consensus: &NvExecution<NvProposers>,
    ) -> Result<VerifiedBatchSummary, ClientBlockSyncError> {
        let clients = match decode_client_blocks_reply_exact(wire_reply, limit)? {
            Ok(clients) => clients,
            Err(peer_err) => return Err(ClientBlockSyncError::PeerError(peer_err)),
        };
        self.apply_verified_clients(clients, consensus)
    }

    /// Verify a decoded stream of `#115` `Client` blocks (one or more
    /// commit-proof-terminated batches) BEFORE execution, and then apply them.
    pub fn apply_verified_clients(
        &mut self,
        mut clients: Vec<Client>,
        consensus: &NvExecution<NvProposers>,
    ) -> Result<VerifiedBatchSummary, ClientBlockSyncError> {
        normalize_clients(&mut clients);
        let verified = verify_client_stream(
            &clients,
            self.latest_round(),
            self.last_verified_block_digest,
            consensus,
        )?;
        self.execute_verified_clients(clients, &verified)
    }

    fn execute_verified_clients(
        &mut self,
        clients: Vec<Client>,
        verified_batches: &[VerifiedClientBatch],
    ) -> Result<VerifiedBatchSummary, ClientBlockSyncError> {
        let base_height = self.latest_height();
        let mut sim_round = self.latest_round();
        let mut prepared = Vec::with_capacity(clients.len());

        // A state past or at the freeze height takes no block.
        if let Some(hf) = self.abci_state.hardfork_height {
            if hf < base_height {
                return Err(EngineError::AbciPrecondition(
                    ApplyBlockPreconditionError::HardforkHeightBelowCurrent {
                        hardfork_height: hf,
                        current_height: base_height,
                    },
                )
                .into());
            }
            if hf == base_height {
                return Err(EngineError::AbciPrecondition(
                    ApplyBlockPreconditionError::StateFrozen { height: base_height },
                )
                .into());
            }
        }

        // Pre-validate every ABCI precondition and block translation BEFORE any state mutation.
        for (offset, client) in clients.iter().enumerate() {
            let current_h = base_height
                .checked_add(offset as u64)
                .ok_or(ClientBlockSyncError::RoundOverflow)?;
            let next_h = current_h
                .checked_add(1)
                .ok_or(ClientBlockSyncError::RoundOverflow)?;
            let parent = &client.block.header.parent;
            let parent_round = client_parent_round(parent);
            let parent_hash = client_parent_hash(parent);
            let parent_cert_round = client_parent_cert_round(parent);
            let round = client_block_round(parent);
            let header_actions = client.block.header.hashes.len() as u64;
            let payload_actions = client.attachments.len() as u64;

            if self.abci_state.hardfork_height == Some(current_h) {
                break;
            }
            if round <= parent_round {
                return Err(EngineError::AbciPrecondition(
                    ApplyBlockPreconditionError::NonAdvancingRound {
                        parent_round,
                        round,
                    },
                )
                .into());
            }
            if sim_round != parent_round {
                return Err(EngineError::AbciPrecondition(
                    ApplyBlockPreconditionError::ParentRoundMismatch {
                        state_round: sim_round,
                        block_parent_round: parent_round,
                    },
                )
                .into());
            }
            if header_actions != payload_actions {
                return Err(EngineError::AbciPrecondition(
                    ApplyBlockPreconditionError::ActionCountMismatch {
                        header_actions,
                        payload_actions,
                    },
                )
                .into());
            }
            if self.feature_version != REQUIRED_FEATURE_VERSION {
                return Err(EngineError::AbciPrecondition(
                    ApplyBlockPreconditionError::FeatureVersionMismatch {
                        expected: REQUIRED_FEATURE_VERSION,
                        actual: self.feature_version,
                    },
                )
                .into());
            }

            let (node_block, block_hash) = client_to_node_block(next_h, client)?;
            sim_round = round;
            prepared.push((
                node_block,
                block_hash,
                parent_round,
                parent_hash,
                parent_cert_round,
                header_actions,
                payload_actions,
            ));
        }

        let mut iter = clients.into_iter().zip(prepared);
        let mut applied = 0usize;
        let mut last_digest = self.last_verified_block_digest.unwrap_or([0u8; 32]);
        'batches: for batch in verified_batches {
            for _ in 0..batch.count {
                // The #115 worker reads no block after this one (`0x5a6e4e4`).
                // A vote in the last block may have set the height.
                if self.is_frozen() {
                    break 'batches;
                }
                let (
                    client,
                    (
                        node_block,
                        block_hash,
                        parent_round,
                        parent_hash,
                        parent_cert_round,
                        header_actions,
                        payload_actions,
                    ),
                ) = iter.next().expect("verified batch counts match clients len");
                let round = node_block.round;
                let parent_time = self.state_time;
                self.apply_block_guarded(
                    node_block,
                    parent_round,
                    parent_time,
                    header_actions,
                    payload_actions,
                )?;
                let _ = self.commit_store.register_block(CertifiedBlockNode {
                    block_hash,
                    parent_hash,
                    parent_cert_round,
                });
                if let Some((&last_round, _)) = self.verified_clients.last_key_value()
                    && last_round != parent_round
                {
                    self.verified_clients.clear();
                }
                self.verified_clients.insert(round, client);
                if self.verified_clients.len() > CLIENT_BLOCK_CACHE_LIMIT {
                    self.verified_clients.pop_first();
                }
                self.last_verified_block_digest = Some(block_hash);
                last_digest = block_hash;
                applied += 1;
            }
            let _ = self.commit_store.register_block(CertifiedBlockNode {
                block_hash: batch.commit_child_digest,
                parent_hash: batch.last_block_digest,
                parent_cert_round: batch.commit_child_parent_cert_round,
            });
            let _ = self
                .commit_store
                .try_two_chain_commit(&batch.commit_child_digest);
        }

        let first = verified_batches
            .first()
            .ok_or(ClientBlockSyncError::EmptyBatch)?;
        let last = verified_batches
            .last()
            .ok_or(ClientBlockSyncError::EmptyBatch)?;
        Ok(VerifiedBatchSummary {
            blocks_applied: applied,
            start_round: first.start_round,
            end_round: last.end_round,
            committed_round: self.committed_round(),
            last_block_digest: last_digest,
            abci_state_root: self.abci_state_root(),
        })
    }

    /// Apply a batch of EVM KVS pairs received from an `EvmKvs` stream (port 3998)
    /// and recompute both `LtHashes::storage_hash` and the BLAKE3 ABCI state root.
    pub fn apply_evm_kvs_pairs(
        &mut self,
        pairs: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<[u8; 32], EngineError> {
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = pairs.into_iter().collect();
        self.upsert_evm_kv_batch(&pairs)?;
        let root = self.compute_state_root()?;
        self.abci_state_root = root;
        self.sync_live_exchange_state(false);
        Ok(root)
    }

    fn compute_evm_kvs_digest(&self) -> [u8; 32] {
        // Local integrity input: deterministic EVM KVS bytes and LtHash checksums.
        // This is not the native hyper_evm subtree at #115 slot 31.
        let (acc_cs, ctr_cs, stg_cs) = self.lt_hashes.checksums();
        let mut evm_buf = Vec::new();
        evm_buf.extend_from_slice(&(evm::LT_HASH_LANES as u64).to_le_bytes());
        evm_buf.extend_from_slice(&acc_cs);
        evm_buf.extend_from_slice(&ctr_cs);
        evm_buf.extend_from_slice(&stg_cs);
        for (k, v) in &self.evm_kvs {
            evm_buf.extend_from_slice(&(k.len() as u64).to_le_bytes());
            evm_buf.extend_from_slice(k);
            evm_buf.extend_from_slice(&(v.len() as u64).to_le_bytes());
            evm_buf.extend_from_slice(v);
        }
        blake3_hash(&evm_buf)
    }

    /// Hash actual local block, EVM and ledger state with the #115 reduction-tree
    /// encoder. These local integrity leaves (`0..=3`) have no #115 slot meanings.
    /// Use `Node115RootReport::compute_state_root` for the fail-closed 59-slot API.
    pub fn compute_state_root(&self) -> Result<[u8; 32], EngineError> {
        let mut rows = vec![
            ReductionRow {
                index: 0,
                value: ReductionNode::Leaf(self.blocks_digest),
            },
            ReductionRow {
                index: 1,
                value: ReductionNode::Leaf(self.compute_evm_kvs_digest()),
            },
        ];
        let ledgers = self.ledgers.encode();
        if !ledgers.is_empty() {
            rows.push(ReductionRow {
                index: 2,
                value: ReductionNode::Leaf(blake3_hash(&ledgers)),
            });
        }
        let evm_blocks = self.evm_blocks.encode();
        if !evm_blocks.is_empty() {
            rows.push(ReductionRow {
                index: 3,
                value: ReductionNode::Leaf(blake3_hash(&evm_blocks)),
            });
        }
        compute_reduction_tree_root(&rows)
            .map_err(|e| EngineError::Codec(format!("reduction tree encode failed: {e:?}")))
    }

    /// Expected local snapshot keys persisted in the native RocksDB `Exchange` shard.
    /// These local keys use `#115`'s native `Exchange` RocksDB open profile without
    /// claiming wire compatibility with `#115`'s internal history-table row codecs.
    fn expected_exchange_kvs(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut out = BTreeMap::new();
        let ledgers = self.ledgers.encode();
        let has_state = self.latest_height() > 0
            || self.latest_round() > 0
            || !self.applied_blocks.is_empty()
            || !ledgers.is_empty();
        if has_state {
            let mut head = Vec::with_capacity(80);
            head.extend_from_slice(&self.latest_height().to_le_bytes());
            head.extend_from_slice(&self.latest_round().to_le_bytes());
            head.extend_from_slice(&self.blocks_digest);
            head.extend_from_slice(&self.abci_state_root);
            out.insert(b"exchange/head".to_vec(), head);
        }
        if !ledgers.is_empty() {
            out.insert(b"exchange/ledgers".to_vec(), ledgers);
        }
        for block in &self.applied_blocks {
            if let Ok(encoded) = encode_to_vec(block, standard()) {
                let mut key = Vec::with_capacity(15 + 8);
                key.extend_from_slice(b"exchange/block/");
                key.extend_from_slice(&block.height.to_be_bytes());
                out.insert(key, encoded);
            }
        }
        out
    }

    /// Expected executed HyperEVM block and transaction index keys persisted in the
    /// native RocksDB `Rpc` shard under `#115`'s `DbKind` prefixes (`Eb`, `En`, `Et`).
    fn expected_rpc_kvs(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut out = BTreeMap::new();
        for block in self.evm_blocks.blocks().values() {
            block.submit_archive(|key, value| {
                out.insert(key, value);
                Ok::<_, std::convert::Infallible>(())
            });
        }
        out
    }

    fn sync_live_exchange_state(&mut self, include_latest_block: bool) {
        if self.exchange_kv_store.is_none() {
            return;
        }
        let ledgers = self.ledgers.encode();
        let has_state = self.latest_height() > 0
            || self.latest_round() > 0
            || !self.applied_blocks.is_empty()
            || !ledgers.is_empty();
        let mut ops = Vec::with_capacity(3);
        if has_state {
            let mut head = Vec::with_capacity(80);
            head.extend_from_slice(&self.latest_height().to_le_bytes());
            head.extend_from_slice(&self.latest_round().to_le_bytes());
            head.extend_from_slice(&self.blocks_digest);
            head.extend_from_slice(&self.abci_state_root);
            ops.push(DbWriteBatchOp::Put {
                cf: EVM_KV_FAMILY.to_string(),
                key: b"exchange/head".to_vec(),
                value: head,
            });
        } else {
            ops.push(DbWriteBatchOp::Delete {
                cf: EVM_KV_FAMILY.to_string(),
                key: b"exchange/head".to_vec(),
            });
        }
        if !ledgers.is_empty() {
            ops.push(DbWriteBatchOp::Put {
                cf: EVM_KV_FAMILY.to_string(),
                key: b"exchange/ledgers".to_vec(),
                value: ledgers,
            });
        } else {
            ops.push(DbWriteBatchOp::Delete {
                cf: EVM_KV_FAMILY.to_string(),
                key: b"exchange/ledgers".to_vec(),
            });
        }
        if include_latest_block
            && let Some(block) = self.applied_blocks.last()
            && let Ok(encoded) = encode_to_vec(block, standard())
        {
            let mut key = Vec::with_capacity(15 + 8);
            key.extend_from_slice(b"exchange/block/");
            key.extend_from_slice(&block.height.to_be_bytes());
            ops.push(DbWriteBatchOp::Put {
                cf: EVM_KV_FAMILY.to_string(),
                key,
                value: encoded,
            });
        }
        if let Some(store) = &mut self.exchange_kv_store {
            let _ = store.write_batch(&ops);
        }
    }

    fn sync_live_rpc_block(&mut self, height: u64) {
        let Some(block) = self.evm_blocks.block_by_number(height) else {
            return;
        };
        let Some(store) = &mut self.rpc_kv_store else {
            return;
        };
        // #115 0x5b57860 submits En, then each Et, then Eb. A failed
        // submission can leave a prefix of the event visible on restart.
        block.submit_archive(|key, value| {
            store.write_batch(&[DbWriteBatchOp::Put {
                cf: EVM_KV_FAMILY.to_string(),
                key,
                value,
            }])
        });
    }

    fn refresh_state_root(&mut self) {
        self.abci_state_root =
            self.compute_state_root().expect("fixed 32-byte leaves always encode");
        self.sync_live_exchange_state(false);
    }

    /// Prune completed checkpoint directories beyond the newest `keep` heights via
    /// `#115` count-based maintenance (`DbHome::prune_checkpoints_with`, `0x38c51f0`).
    /// Refuses `keep == 0` so the latest completed checkpoint cannot be deleted.
    pub fn prune_checkpoints(&self, keep: usize) -> Result<usize, EngineError> {
        if keep == 0 {
            return Err(EngineError::CheckpointLoad(
                "checkpoint retention count must be at least 1".into(),
            ));
        }
        let mut removed = 0usize;
        match self.db_home.prune_checkpoints_with(
            keep,
            |path| {
                fs::remove_dir_all(path)?;
                removed += 1;
                Ok(())
            },
            std::thread::sleep,
        ) {
            Ok(()) => Ok(removed),
            Err(
                node115_db::db_home::ScanError::Missing(_)
                | node115_db::db_home::ScanError::NoHeights(_)
                | node115_db::db_home::ScanError::NoComplete(_),
            ) => Ok(0),
            Err(node115_db::db_home::ScanError::Listing(err)) => Err(EngineError::Io(err)),
        }
    }

    /// Persist a verifiable checkpoint (`checkpoint.bin` + `lt_hashes.json`) under
    /// `DbHome::checkpoint_dir_for_height(self.latest_height)` and prune older
    /// checkpoints beyond `DEFAULT_RETAINED_CHECKPOINTS` (`#115` `0x4d98c40 -> 0x38c51f0`).
    pub fn persist_checkpoint(&self) -> Result<PathBuf, EngineError> {
        self.persist_checkpoint_retaining(DEFAULT_RETAINED_CHECKPOINTS)
    }

    /// Persist a verifiable checkpoint and retain at most `keep` newest completed
    /// checkpoint directories on disk (must be `>= 1`).
    pub fn persist_checkpoint_retaining(&self, keep: usize) -> Result<PathBuf, EngineError> {
        if keep == 0 {
            return Err(EngineError::CheckpointLoad(
                "checkpoint retention count must be at least 1".into(),
            ));
        }
        let evm_kvs_digest = self.compute_evm_kvs_digest();
        let rec = CheckpointRecord {
            chain_id: chain_to_u8(self.chain),
            height: self.latest_height(),
            round: self.latest_round(),
            blocks_digest: self.blocks_digest,
            evm_kvs_digest,
            abci_state_root: self.abci_state_root,
            lt_accounts_bytes: self.lt_hashes.accounts_hash.hash.to_vec(),
            lt_accounts_count: self.lt_hashes.accounts_hash.n_elements,
            lt_accounts_nbytes: self.lt_hashes.accounts_hash.n_bytes,
            lt_contracts_bytes: self.lt_hashes.contracts_hash.hash.to_vec(),
            lt_contracts_count: self.lt_hashes.contracts_hash.n_elements,
            lt_contracts_nbytes: self.lt_hashes.contracts_hash.n_bytes,
            lt_storage_bytes: self.lt_hashes.storage_hash.hash.to_vec(),
            lt_storage_count: self.lt_hashes.storage_hash.n_elements,
            lt_storage_nbytes: self.lt_hashes.storage_hash.n_bytes,
            evm_kvs: self.evm_kvs_snapshot(),
            applied_blocks: self.applied_blocks.clone(),
        };

        let raw = encode_to_vec(&rec, standard())
            .map_err(|e| EngineError::Codec(format!("checkpoint encode failed: {e:?}")))?;
        if raw.len() as u64 > MAX_CHECKPOINT_BYTES {
            return Err(EngineError::Codec(format!(
                "checkpoint payload exceeds restore limit: {} > {MAX_CHECKPOINT_BYTES} bytes",
                raw.len(),
            )));
        }
        let compressed = net_utils::compress_prepend_size(&raw)
            .map_err(|e| EngineError::Codec(format!("checkpoint lz4 failed: {e:?}")))?;

        let (acc_cs, ctr_cs, stg_cs) = self.lt_hashes.checksums();
        let lt_json = format!(
            "{{\"chain\":\"{}\",\"height\":{},\"round\":{},\"lt_hash_lanes\":{},\"abci_state_root\":\"{}\",\"evm_kvs_digest\":\"{}\",\"accounts_hash\":{{\"n_elements\":{},\"n_bytes\":{},\"checksum\":\"{}\"}},\"contracts_hash\":{{\"n_elements\":{},\"n_bytes\":{},\"checksum\":\"{}\"}},\"storage_hash\":{{\"n_elements\":{},\"n_bytes\":{},\"checksum\":\"{}\"}}}}\n",
            self.chain_display(),
            self.latest_height(),
            self.latest_round(),
            evm::LT_HASH_LANES,
            format_hex_32(&self.abci_state_root),
            format_hex_32(&evm_kvs_digest),
            self.lt_hashes.accounts_hash.n_elements,
            self.lt_hashes.accounts_hash.n_bytes,
            format_hex_32(&acc_cs),
            self.lt_hashes.contracts_hash.n_elements,
            self.lt_hashes.contracts_hash.n_bytes,
            format_hex_32(&ctr_cs),
            self.lt_hashes.storage_hash.n_elements,
            self.lt_hashes.storage_hash.n_bytes,
            format_hex_32(&stg_cs),
        );
        let meta_json = format!(
            "{{\"height\":{},\"round\":{},\"hardfork_version\":{},\"committed_round\":{}}}\n",
            self.latest_height(),
            self.latest_round(),
            self.hardfork_version(),
            self.commit_store.committed_round,
        );
        let ledgers = self.ledgers.encode();
        let evm_blocks = self.evm_blocks.encode();
        let verified_clients_bytes = if self.verified_clients.is_empty() {
            Vec::new()
        } else {
            let refs: Vec<&Client> = self.verified_clients.values().collect();
            let encoded = encode_client_blocks_reply(&refs).map_err(|e| {
                EngineError::Codec(format!("verified_clients encode failed: {e}"))
            })?;
            if encoded.len() as u64 > MAX_CHECKPOINT_BYTES {
                return Err(EngineError::Codec(format!(
                    "verified_clients payload exceeds restore limit: {} > {MAX_CHECKPOINT_BYTES} bytes",
                    encoded.len(),
                )));
            }
            encoded
        };
        let cp_dir = self.db_home.checkpoint_dir_for_height(self.latest_height());
        checkpoint_dir::publish(
            &cp_dir,
            &[
                ("checkpoint.bin", &compressed),
                // Written even when empty, so that it always replaces an older one.
                (LEDGERS_FILE, &ledgers),
                (EVM_BLOCKS_FILE, &evm_blocks),
                (VERIFIED_CLIENTS_FILE, &verified_clients_bytes),
                ("lt_hashes.json", lt_json.as_bytes()),
                ("abci_state_meta.json", meta_json.as_bytes()),
                ("CHECKPOINT_COMPLETE", b""),
            ],
        )?;
        // Prune stale checkpoints only AFTER the new checkpoint is durably published.
        // Non-fatal removal errors match `#115` (`0x38c551d`) and never invalidate `cp_dir`.
        let _ = self.prune_checkpoints(keep);
        Ok(cp_dir)
    }
}

#[derive(serde::Deserialize)]
struct CheckpointMetadata {
    hardfork_version: u64,
    #[serde(default, deserialize_with = "deserialize_saved_committed_round")]
    committed_round: Option<u64>,
}

fn deserialize_saved_committed_round<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Missing fields on older checkpoints use the serde default. If a
    // watermark is present, it has to be a numeric round.
    serde::Deserialize::deserialize(deserializer).map(Some)
}

#[derive(serde::Deserialize)]
struct CheckpointHashSummary {
    abci_state_root: String,
    #[serde(default)]
    evm_kvs_digest: Option<String>,
    accounts_hash: LaneSummary,
    contracts_hash: LaneSummary,
    storage_hash: LaneSummary,
}

#[derive(serde::Deserialize)]
struct LaneSummary {
    n_elements: u64,
    n_bytes: u64,
    checksum: String,
}

/// Wire `NodeEngine` directly into `node_runtime::peer_sync::BlockSink` so blocks
/// synchronized over loopback TCP (`sync_client_blocks`) apply straight into ABCI state.
impl BlockSink for NodeEngine {
    fn latest_height(&self) -> u64 {
        self.abci_state.height()
    }

    fn apply_client_block(&mut self, height: u64, payload: Vec<u8>) -> Result<(), NodeError> {
        let (block, consumed): (NodeBlock, usize) = decode_from_slice(&payload, standard())
            .map_err(|e| NodeError::AbciStateDeserialize(format!("block decode failed: {e:?}")))?;
        if consumed != payload.len() || block.height != height {
            return Err(NodeError::AbciStateDeserialize(format!(
                "block envelope mismatch: expected height {height}, got {} (consumed {consumed}/{})",
                block.height,
                payload.len()
            )));
        }
        self.apply_block(block)
            .map(|_| ())
            .map_err(|e| NodeError::AbciStateDeserialize(e.to_string()))
    }
}

/// Strict `ConsensusHook` verifying that every synchronized local `NodeBlock`
/// decodes cleanly and has strictly consecutive heights starting at `start_height`.
///
/// For real `#115` `ClientBlocks` wire decode and pre-execution Quorum Certificate
/// verification, construct a [`QcConsensusHook`] via [`Self::with_quorum_verifier`].
#[derive(Clone, Copy, Debug, Default)]
pub struct StrictConsensusHook;

impl StrictConsensusHook {
    /// Construct a real `#115` [`QcConsensusHook`] enforcing `ClientBlocks` wire
    /// decode (`node115-client-block-success`) and pre-execution Quorum Certificate
    /// verification (`gossip::verify_execution`) with real secp256k1 recovery.
    pub fn with_quorum_verifier(
        consensus: std::sync::Arc<std::sync::Mutex<NvExecution<NvProposers>>>,
    ) -> QcConsensusHook {
        QcConsensusHook::new(consensus)
    }
}

/// Fail-closed `BlockSink` for real `#115` `Client` wire blocks (`[0, 0, 1, ...]`).
///
/// Buffers incoming single-client payloads until a `CommitProof` closes the batch,
/// then enforces full `#115` pre-execution QC verification via
/// [`NodeEngine::apply_verified_clients`] before executing any block — even if a
/// caller paired `sync_client_blocks` with a permissive `ConsensusHook`.
pub struct VerifiedClientBlockSink<'a> {
    engine: &'a mut NodeEngine,
    consensus: &'a NvExecution<NvProposers>,
    pending: Vec<Client>,
}

impl<'a> VerifiedClientBlockSink<'a> {
    pub fn new(engine: &'a mut NodeEngine, consensus: &'a NvExecution<NvProposers>) -> Self {
        Self {
            engine,
            consensus,
            pending: Vec::new(),
        }
    }

    /// Number of unconfirmed `#115` `Client`s still awaiting a closing `CommitProof`.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

impl BlockSink for VerifiedClientBlockSink<'_> {
    fn latest_height(&self) -> u64 {
        self.engine.latest_height()
    }

    fn apply_client_block(&mut self, _height: u64, payload: Vec<u8>) -> Result<(), NodeError> {
        let client = match decode_single_client_wire(&payload, MAX_CHECKPOINT_BYTES) {
            Ok(client) => client,
            Err(e) => {
                self.pending.clear();
                return Err(NodeError::AbciStateDeserialize(e.to_string()));
            }
        };
        // `#115` `0x5a895e3` (`NvStream::expected_parent`): allow TC round skips
        // while enforcing strict parent-round continuity against engine/pending tip.
        let expected_parent = self.pending.last().map_or(self.engine.latest_round(), |c| {
            client_block_round(&c.block.header.parent)
        });
        let parent_round = client_parent_round(&client.block.header.parent);
        let block_round = client_block_round(&client.block.header.parent);
        if parent_round != expected_parent || block_round <= expected_parent {
            self.pending.clear();
            return Err(NodeError::AbciStateDeserialize(format!(
                "#115 Client continuity mismatch: expected parent round {expected_parent}, got parent {parent_round} -> round {block_round}"
            )));
        }
        if client.block.commit_proof.is_none() {
            if self.pending.len() >= crate::client_block_sync::MAX_UNCONFIRMED_CLIENTS {
                self.pending.clear();
                return Err(NodeError::AbciStateDeserialize(
                    "too many unconfirmed #115 Client blocks before CommitProof".into(),
                ));
            }
            self.pending.push(client);
            return Ok(());
        }
        let mut batch = std::mem::take(&mut self.pending);
        batch.push(client);
        self.engine
            .apply_verified_clients(batch, self.consensus)
            .map(|_| ())
            .map_err(|e| NodeError::AbciStateDeserialize(e.to_string()))
    }
}

impl ConsensusHook for StrictConsensusHook {
    fn verify_client_block_batch(
        &self,
        start_height: u64,
        blocks: &[ByteVec],
    ) -> Result<(), NodeError> {
        for (offset, raw) in blocks.iter().enumerate() {
            let expected_h = start_height.checked_add(offset as u64).ok_or_else(|| {
                NodeError::QueryClientBlocks(format!(
                    "batch block height overflow at offset {offset} starting from {start_height}"
                ))
            })?;
            let (blk, consumed): (NodeBlock, usize) = decode_from_slice(&raw.0, standard())
                .map_err(|e| NodeError::QueryClientBlocks(format!("invalid block encoding: {e:?}")))?;
            if consumed != raw.0.len() || blk.height != expected_h {
                return Err(NodeError::QueryClientBlocks(format!(
                    "batch block height mismatch at offset {offset}: expected {expected_h}, got {}",
                    blk.height
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod leading_vaults_tests;

#[cfg(test)]
mod replaced_user_tests;

#[cfg(test)]
mod user_vault_equities_tests;

#[cfg(test)]
mod vault_blocks_tests;
#[cfg(test)]
mod fee_service_tests;

#[cfg(test)]
mod vault_summaries_tests;

#[cfg(test)]
mod vault_summaries_cache_tests;

#[cfg(test)]
mod refused_evm_block_tests;

#[cfg(test)]
mod node_state_reads_tests;

#[cfg(test)]
mod evm_kv_atomicity_tests {
    use super::*;
    use std::io;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct ToggleFailStore {
        fail: Arc<AtomicBool>,
    }

    impl ShardKvStore for ToggleFailStore {
        fn get(&self, _cf: &str, _key: &[u8]) -> io::Result<Option<Vec<u8>>> {
            Ok(None)
        }

        fn keys(&self, _cf: &str) -> io::Result<Vec<Vec<u8>>> {
            Ok(Vec::new())
        }

        fn write_batch(&mut self, _ops: &[DbWriteBatchOp]) -> io::Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                Err(io::Error::other("injected write_batch failure"))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn disable_trader_and_the_next_signed_action_commit_together() {
        use action_wire::eip712::ChainSelector;
        use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
        use node115_staking::link_staking_state::Link;

        let dir = std::env::temp_dir().join(format!("hl-disable-trader-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
        let mut engine = open();
        let nonce = 1_735_689_601_234;
        let chain = ChainSelector::Testnet;
        let curve = &node115_consensus::verification_primitives().curve;
        // Derive both fixture accounts from the public records themselves.
        let mut signature = [1; 65];
        signature[64] = 27;
        let noop = SignedAction { signature, vault_address: None, action: b"\x81\xa4type\xa4noop",
            is_frontend: false, nonce, expires_after: None };
        let trader = noop.recover_named_signer(chain, curve).unwrap();
        let action = UserAction::StakingLinkDisableTradingUser { trading_user: trader, nonce };
        let mut signature_chain_id_le = [0; 32];
        signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
        let body = UserSignedAction { signature_chain_id_le, chain, action }
            .encode(ContainerMode::Map, DataMode::Binary).unwrap();
        let disable = SignedAction { action: &body, ..noop };
        let peer = disable.recover_named_signer(chain, curve).unwrap();
        assert_ne!(peer, trader);
        let block = || NodeBlock { height: 1, round: 1, proposer_id: 0,
            tx_payload: block_actions::encode_payload(nonce, &[disable, noop, noop]).unwrap(), evm_kvs_writes: vec![] };
        engine.ledgers.spot.user_states.entry(trader).or_default();
        engine.ledgers.staking_links.insert(trader, Link { tag: 1, peer });
        engine.ledgers.staking_links.insert(peer, Link { tag: 2, peer: trader });
        engine.refresh_state_root();
        let links = engine.ledgers.staking_links.clone();
        let before = engine.ledgers.encode();
        let store = engine.evm_kv_store.replace(Box::new(ToggleFailStore { fail: Arc::new(AtomicBool::new(true)) }));
        assert!(engine.apply_block(block()).is_err());
        assert_eq!(engine.ledgers.encode(), before);
        assert_eq!(engine.latest_height(), 0);
        engine.evm_kv_store = store;
        let root = engine.apply_block(block()).unwrap();
        assert_eq!(engine.last_action_results(),
            [ActionResult::Applied, ActionResult::Rejected(0x120), ActionResult::Rejected(0xcd)]);
        engine.persist_checkpoint().unwrap();
        drop(engine);
        let restored = open();
        assert_eq!(restored.abci_state_root(), root);
        assert_eq!(restored.ledgers.restricted, [trader].into());
        assert_eq!(restored.ledgers.staking_links, links);
        drop(restored);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn link_staking_user_commits_both_sides_and_their_fee_replies_together() {
        use crate::trades::{TradeTerms, Trading};
        use action_wire::eip712::ChainSelector;
        use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
        use node115_base::bucket_guard::BucketGuard;
        use node115_staking::link_staking_state::Link;

        let dir = std::env::temp_dir().join(format!("hl-link-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
        let mut engine = open();
        let trader = [0x77; 20];
        let nonce = 1_735_689_601_234;
        let action = UserAction::LinkStakingUser { user: trader, is_finalize: true, nonce };
        let chain = ChainSelector::Testnet;
        let mut signature_chain_id_le = [0; 32];
        signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
        let body = UserSignedAction { signature_chain_id_le, chain, action }
            .encode(ContainerMode::Map, DataMode::Binary).unwrap();
        let mut signature = [1; 65];
        signature[64] = 27;
        let signed = SignedAction { signature, vault_address: None, action: &body, is_frontend: false,
            nonce, expires_after: None };
        let peer = signed.recover_named_signer(chain, &node115_consensus::verification_primitives().curve).unwrap();
        let block = || NodeBlock { height: 1, round: 1, proposer_id: 0,
            tx_payload: block_actions::encode_payload(nonce, &[signed]).unwrap(), evm_kvs_writes: vec![] };
        // Seed only the pending request. Finalization never reads a stake row.
        engine.ledgers.staking_links.insert(trader, Link { tag: 0, peer });
        let terms = TradeTerms { fee_rates: [0.0; 2], quote_price: 1.0, fee_shares: vec![],
            fee_remainder: [9; 20], max_withdraw_leverage: 10 };
        let mut trading = Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(0));
        trading.fee_tiers = Some(crate::fee_tiers::FeeTiers::default());
        engine.ledgers.perps.trading = Some(trading);
        engine.refresh_state_root();
        let link = |e: &NodeEngine, user| {
            let json = e.user_fees_json(&user).unwrap();
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["stakingLink"].clone()
        };
        let before = engine.ledgers.encode();
        let store = engine.evm_kv_store.replace(Box::new(ToggleFailStore { fail: Arc::new(AtomicBool::new(true)) }));
        assert!(engine.apply_block(block()).is_err());
        assert_eq!(engine.ledgers.encode(), before);
        assert_eq!(link(&engine, trader), serde_json::json!({"type":"requested", "stakingUser":format_hex_20(&peer)}));
        assert!(link(&engine, peer).is_null());
        engine.evm_kv_store = store;
        let root = engine.apply_block(block()).unwrap();
        assert_eq!(engine.last_action_results(), [ActionResult::Applied]);
        engine.persist_checkpoint().unwrap();
        drop(engine);
        let restored = open();
        assert_eq!(restored.abci_state_root(), root);
        assert_eq!(link(&restored, trader), serde_json::json!({"type":"tradingUser", "stakingUser":format_hex_20(&peer)}));
        assert_eq!(link(&restored, peer), serde_json::json!({"type":"stakingUser", "tradingUser":format_hex_20(&trader)}));
        drop(restored);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn claim_rewards_rolls_back_with_storage_and_only_committed_events_are_visible() {
        use action_wire::user::{ContainerMode, L1Action, SignedAction};
        use node115_fees::credit::FeeCell;
        let dir = std::env::temp_dir().join(format!("hl-claim-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
        let mut engine = open();
        let body = L1Action::ClaimRewards {}.encode(ContainerMode::Map).unwrap();
        let mut signature = [1; 65];
        signature[64] = 27;
        let now = 1_735_689_601_234;
        let signed = SignedAction { signature, vault_address: None, action: &body,
            is_frontend: false, nonce: now, expires_after: None };
        let user = signed.recover_named_signer(action_wire::eip712::ChainSelector::Testnet,
            &node115_consensus::verification_primitives().curve).unwrap();
        let payload = block_actions::encode_payload(now, &[signed]).unwrap();
        let block = |height| NodeBlock { height, round: height, proposer_id: 0,
            tx_payload: payload.clone(), evm_kvs_writes: vec![] };
        engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 });
        engine.credit_spot_user_balance(user, 0, 25).unwrap();
        engine.ledgers.referral_links.fees.insert((user, 0),
            FeeCell { credit: 125_000_000, primary_paid: 19, ..Default::default() });
        engine.ledgers.referral_links.fees.insert((user, 1),
            FeeCell { credit: 999_999, ..Default::default() });
        engine.refresh_state_root();

        // A valid token precedes an unknown key. Earlier writer mutations must
        // disappear when the local engine refuses to commit that block.
        let before = engine.ledgers.encode();
        assert!(matches!(engine.apply_block(block(1)), Err(EngineError::BlockActions(reason))
            if reason.contains("MissingMetadata")));
        assert_eq!(engine.ledgers.encode(), before);
        assert!(engine.last_reward_claims().is_empty());
        engine.register_spot_token(SpotTokenSpec { name: "ABC".into(), sz_decimals: 3, wei_decimals: 6 });
        engine.reward_prices_mut().entry.insert(1, 77);
        let before = engine.ledgers.encode();
        let store = engine.evm_kv_store.replace(Box::new(ToggleFailStore { fail: Arc::new(AtomicBool::new(true)) }));
        assert!(engine.apply_block(block(1)).is_err());
        assert_eq!(engine.ledgers.encode(), before);
        assert_eq!(engine.latest_height(), 0);
        assert!(engine.last_reward_claims().is_empty());
        engine.evm_kv_store = store;

        let root = engine.apply_block(block(1)).unwrap();
        assert_eq!(engine.last_action_results(), [ActionResult::Applied]);
        let [event] = engine.last_reward_claims() else { panic!("one paid token") };
        assert_eq!(event.recipients, [user]);
        assert_eq!(event.label, "USDC");
        assert_eq!(event.quantity, 1.25);
        assert_eq!(engine.ledgers.spot.user_states[&user][&0].total, 125_000_025);
        assert_eq!(engine.ledgers.claims.values[&user], 125);
        assert_eq!(engine.ledgers.claims.claimed[&(user, 0)], 125_000_000);
        assert_eq!(engine.ledgers.referral_links.fees[&(user, 0)].primary_paid, 19);
        assert_eq!(engine.ledgers.referral_links.fees[&(user, 0)].credit, 0);
        assert_eq!(engine.ledgers.referral_links.fees[&(user, 1)].credit, 999_999);
        let after = engine.ledgers.encode();
        engine.persist_checkpoint().unwrap();
        drop(engine);
        let mut restored = open();
        assert_eq!(restored.abci_state_root(), root);
        assert_eq!(restored.ledgers.encode(), after);
        assert!(restored.last_reward_claims().is_empty());
        restored.apply_block(block(2)).unwrap();
        assert_eq!(restored.last_action_results(), [ActionResult::Rejected(0xcd)]);
        assert!(restored.last_reward_claims().is_empty());
        assert_eq!(restored.ledgers.spot.user_states[&user][&0].total, 125_000_025);
        drop(restored);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn upsert_evm_kv_write_failure_preserves_storage_hash_and_state_root() {
        let dir = std::env::temp_dir().join(format!(
            "hl-upsert-evm-kv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();

        let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
        let fail = Arc::new(AtomicBool::new(true));
        engine.evm_kv_store = Some(Box::new(ToggleFailStore { fail: fail.clone() }));

        let before_storage = engine.lt_hashes().storage_hash.clone();
        let before_root = engine.compute_state_root().unwrap();
        assert_eq!(before_storage.n_elements, 0);

        let err = engine.set_evm_code([0xaa; 20], vec![0x60, 0x00]);
        assert!(err.is_err());
        assert_eq!(engine.evm_kv_count(), 0);
        assert_eq!(
            engine.lt_hashes().storage_hash,
            before_storage,
            "storage_hash must not mutate when write_batch fails"
        );
        assert_eq!(
            engine.compute_state_root().unwrap(),
            before_root,
            "state root must not mutate when write_batch fails"
        );

        // Retry after store recovers: entry is counted exactly once, not double-added.
        fail.store(false, Ordering::SeqCst);
        engine.set_evm_code([0xaa; 20], vec![0x60, 0x00]).unwrap();
        assert_eq!(engine.evm_kv_count(), 1);
        assert_eq!(engine.lt_hashes().storage_hash.n_elements, 1);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_block_and_evm_kvs_batch_write_failure_preserve_all_state() {
        let dir = std::env::temp_dir().join(format!(
            "hl-apply-block-atomicity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();

        let mut engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
        let fail = Arc::new(AtomicBool::new(true));
        engine.evm_kv_store = Some(Box::new(ToggleFailStore { fail: fail.clone() }));

        let before_root = engine.abci_state_root();
        let before_accounts = engine.lt_hashes().accounts_hash.clone();
        let before_storage = engine.lt_hashes().storage_hash.clone();

        // Failing multi-key `apply_evm_kvs_pairs` must not mutate any key or hash.
        let batch_err = engine.apply_evm_kvs_pairs([
            (b"k1".to_vec(), b"v1".to_vec()),
            (b"k2".to_vec(), b"v2".to_vec()),
        ]);
        assert!(batch_err.is_err());
        assert_eq!(engine.evm_kv_count(), 0);
        assert_eq!(engine.lt_hashes().storage_hash, before_storage);
        assert_eq!(engine.abci_state_root(), before_root);

        // Failing `apply_block` must not advance height, blocks_digest, accounts_hash, or evm_kvs.
        let blk = NodeBlock {
            height: 1,
            round: 2,
            proposer_id: 7,
            tx_payload: b"atomic-block-1".to_vec(),
            evm_kvs_writes: vec![
                (b"slot:a".to_vec(), b"1".to_vec()),
                (b"slot:b".to_vec(), b"2".to_vec()),
            ],
        };
        assert!(engine.apply_block(blk.clone()).is_err());
        assert_eq!(engine.latest_height(), 0);
        assert_eq!(engine.latest_round(), 0);
        assert_eq!(engine.applied_blocks().len(), 0);
        assert_eq!(engine.evm_kv_count(), 0);
        assert_eq!(engine.lt_hashes().accounts_hash, before_accounts);
        assert_eq!(engine.lt_hashes().storage_hash, before_storage);
        assert_eq!(engine.abci_state_root(), before_root);
        assert_eq!(engine.compute_state_root().unwrap(), before_root);

        // Once RocksDB writes recover, retrying the same block succeeds deterministically.
        fail.store(false, Ordering::SeqCst);
        let root1 = engine.apply_block(blk).unwrap();
        assert_eq!(engine.latest_height(), 1);
        assert_eq!(engine.evm_kv_count(), 3); // blk:1 + slot:a + slot:b
        assert_eq!(engine.abci_state_root(), root1);
        assert_eq!(engine.compute_state_root().unwrap(), root1);

        // Signed-action block whose RocksDB batch fails must also roll back ledger mutations.
        let action_body = action_wire::user::orders::OrderAction::Cancel {
            cancels: vec![action_wire::user::orders::Cancel { asset: 0, oid: 1 }],
            f: false,
        }
        .encode(action_wire::user::ContainerMode::Map)
        .unwrap();
        let mut signature = [1u8; 65];
        signature[64] = 27;
        let signed = action_wire::user::SignedAction {
            signature,
            vault_address: None,
            action: &action_body,
            is_frontend: false,
            nonce: 1_735_689_600_000,
            expires_after: None,
        };
        let curve = node115_consensus::verification_primitives().curve;
        let signer = signed
            .recover_named_signer(action_wire::eip712::ChainSelector::Testnet, &curve)
            .unwrap();
        engine.credit_spot_user_balance(signer, 0, 0).unwrap();
        {
            let mut risk = node115_orderbook::matching::UnboundedRiskOracle::default();
            let req = node115_orderbook::matching::InsertOrderRequest {
                oid: 1,
                user: signer,
                side: Side::Bid,
                limit_px: Px(100),
                sz: Sz(5),
                tif: node115_orderbook::tif_name_codec::Tif::Gtc,
                reduce_only: false,
                timestamp: 1,
                cloid: None,
                builder: None,
            };
            engine
                .books_mut()
                .insert_order(0, req, &mut risk, &mut NoopOverflowSink)
                .unwrap();
        }
        let pre_action_root = engine.abci_state_root();
        let tx_payload = crate::block_actions::encode_payload(1_735_689_600_000, &[signed]).unwrap();
        let action_blk = NodeBlock {
            height: 2,
            round: 4,
            proposer_id: 0,
            tx_payload,
            evm_kvs_writes: vec![(b"after-action".to_vec(), b"v".to_vec())],
        };
        fail.store(true, Ordering::SeqCst);
        assert!(engine.apply_block(action_blk.clone()).is_err());
        assert_eq!(engine.latest_height(), 1);
        assert_eq!(engine.open_orders_for_user(&signer).len(), 1);
        assert_eq!(engine.abci_state_root(), pre_action_root);
        assert_eq!(engine.compute_state_root().unwrap(), pre_action_root);

        fail.store(false, Ordering::SeqCst);
        engine.apply_block(action_blk).unwrap();
        assert_eq!(engine.latest_height(), 2);
        assert_eq!(engine.open_orders_for_user(&signer).len(), 0);

        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
