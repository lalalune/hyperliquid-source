#![forbid(unsafe_code)]
//! Node #115 HyperEVM execution component (`l1/src/evm/*`, `revm-precompile`).
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

pub mod address_reads;
pub mod blake2f;
pub mod bls12_381;
pub mod bn254;
pub mod bn254_pairing;
pub mod db_adapter;
pub mod ecrecover;
pub mod executor;
mod field256;
pub mod interpreter;
pub mod journal;
pub mod modexp;
pub mod p256;
pub mod ripemd160;
pub mod sha256;
pub mod system_contracts;
pub mod u256;
pub mod archive;
pub mod deposit_logs;
pub mod deposit_filter;
pub mod fork_state;
pub mod gas;
pub mod lt_hash;
pub mod precompile_error;
pub mod precompiles;
pub mod result_hex;
pub mod result_human;
pub mod system;
pub mod system_transactions;
pub mod usdc_holdings;
pub mod core_writer_action;
pub mod core_writer_gate;
pub mod block_log_scan;
pub mod block_receipts;
pub mod block_nonces;
pub mod block_select;

pub use gas::{
    admit_mode13_gas, compute_mode13_gas, Mode13GasAdmission, Mode13GasBreakdown, Mode13GasInput,
};
pub use lt_hash::{EvmDbKeyspace, EvmLtHashes, LtHash, LT_HASH_BYTES, LT_HASH_LANES};
pub use system::{
    encode_core_writer_frame, is_core_writer_action_id_active, parse_core_writer_frame,
    read_precompile_input_decoder, CoreWriterFrame, CoreWriterFrameError, EvmBlockKind,
    ReadPrecompileInputDecoder, SystemContractSpec, BIG_BLOCK_GAS_LIMIT, BIG_BLOCK_GUARD_PAIR,
    BUILD_BIG_BLOCK_LABEL, BUILD_SMALL_BLOCK_LABEL, CORE_WRITER_ACTIVE_ACTION_IDS,
    CORE_WRITER_ADDRESS, CORE_WRITER_MAX_ACTION_ID, CORE_WRITER_MAX_RAW_LEN,
    CORE_WRITER_MIN_RAW_LEN, CORE_WRITER_RAW_ACTION_EVENT, CORE_WRITER_VERSION_V1,
    HYPER_EVM_SYSTEM_CONTRACTS, HYPE_RECEIVED_EVENT, HYPE_SYSTEM_ADDRESS, SMALL_BLOCK_GAS_LIMIT,
    SMALL_BLOCK_GUARD_PAIR, WHYPE_SYSTEM_ADDRESS,
};
pub use node115_child_reserve_fold::{
    fold as fold_child_reserve, CallResultWords, FrameWords, SpecialStatus54,
};
pub use node115_evm_precompile_outcome_names::ReadPrecompileOutcomeName;
pub use node115_evm_tx_type_names::Node115EvmTransactionType;
pub use node115_read_precompile_result::ReadPrecompileResultKind;
pub use node115_sstore_warm::{
    execute as execute_warm_sstore, Account as WarmSstoreAccount, Fault as WarmSstoreFault,
    GasParams as WarmSstoreGasParams, Host as WarmSstoreHost,
    Interpreter as WarmSstoreInterpreter, Journal as WarmSstoreJournal, Slot as WarmSstoreSlot,
    Status as WarmSstoreStatus,
};
pub use node115_token_id::{keccak256, Keccak256};
pub use node115_transient_rollback_branches::{
    erase_controls as erase_transient_controls, restore as restore_transient_journal,
    InvalidControls as TransientInvalidControls, Journal as TransientJournal,
    Transient as TransientStorage,
};
pub use precompile_error::PrecompileError;
pub use precompiles::{
    execute_l1_block_number_precompile, is_scaled_precompile_active, read_precompile_address,
    read_precompile_fixed_output_len, read_precompile_preflight_gas, read_precompile_total_gas,
    run_scaled_precompile, scaled_precompile_divisor, ReadPrecompileOutput, ScaledPrecompileError,
    READ_PRECOMPILE_BASE_GAS, READ_PRECOMPILE_GAS_PER_BYTE, READ_PRECOMPILE_MAX_INPUT_LEN,
    READ_PRECOMPILE_SUFFIXES, SCALED_PRECOMPILES,
};

/// 20-byte EVM address.
pub type Address = [u8; 20];
/// 32-byte hash.
pub type B256 = [u8; 32];

pub use db_adapter::{
    AccountChange, AccountInfo, CommitError, EvmDatabase, EvmDatabaseCommit, StateChanges,
    missing_block_hash, KECCAK_EMPTY,
};
pub use executor::{
    build_big_evm_block_and_apply_l1_effects, build_evm_block_and_apply_l1_effects,
    build_evm_block_from_pools, build_small_evm_block_and_apply_l1_effects, extract_l1_effects, AccessListItem, BlockExecutor, TxEnvelope,
    BlockOutput, ExecError, ExecutorConfig, HyperEvmPrecompiles, L1Effect, L1EffectSink, Receipt,
    ScaledHyperEvmPrecompiles, Transaction, TxKind, TxRejection,
};
pub use interpreter::{ExitKind, Fatal, Halt, Machine, Precompiles};
pub use system_contracts::install_system_contracts;
pub use u256::U256;

pub use fork_state::{
    clamp_base_fee_wei, dispatch_read_precompile, EvmAccountRecord, EvmStateAdapter,
    EvmStateCheckpoint, HyperEvmBlockEnv, HyperEvmSpecId, ReadPrecompileProvider,
    TxAdmissionError, BIG_BLOCK_FEE_STATE_OFFSET, CORE_WRITER_JUMP_TABLE_TARGETS,
    EVM_DB_ACCOUNTS_SELECTOR, EVM_DB_CONTRACTS_SELECTOR, EVM_DB_STORAGE_SELECTOR,
    HYPER_EVM_HARDFORK_NAMES, LT_HASHES_FILENAME, MIN_BASE_FEE_WEI, OSAKA_TX_GAS_LIMIT_CAP,
    SMALL_BLOCK_FEE_STATE_OFFSET,
};
