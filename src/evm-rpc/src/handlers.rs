//! Node #115 EVM JSON-RPC 2.0 request parser, batch/single dispatcher,
//! storage-backed 29-method handler set, and error envelope serializer.
//!
//! Target ELF: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Grounded directly in node #115 `.text` and `.rodata`:
//! - `0x2e3cb60..0x2e3ed03` (`8,611 B`, `evm_rpc/src/method_router.rs`):
//!   - `0x2e3da67`: `0x100000` (`1,048,576` B = 1 MiB) HTTP JSON-RPC request body limit.
//!   - `0x616787`: `"Parse error"` (`-32700`), `0x616792`: `"Invalid request"` (`-32600`),
//!     `0x453cf0`: `"Method not found"` (`-32601`), `0x6167a1`: `"Invalid params"` (`-32602`).
//!   - `0x617e88` / `0x453040`: `Content-Type: application/json`.
//! - `0x2a05f60` (26 core methods), `0x2e375a0` (`net_version`, `web3_clientVersion`),
//!   `0x17512f3` (`eth_sendRawTransaction`): all 29 registered JSON-RPC methods.

#[path = "storage_slot_text.rs"]
pub mod storage_slot_text;
#[path = "storage_named.rs"]
mod storage_named;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use evm::{keccak256, EvmStateAdapter, BIG_BLOCK_GAS_LIMIT, SMALL_BLOCK_GAS_LIMIT};
use global_constants::ChainName;
use node115_block_number_text::{parse_number_text, NumberSelector};
use node115_raw_response_translation::{encode_selected, select::SelectionError, Data, Finished};

use crate::block_id::{parse_block_id_text, BlockIdText};
use crate::fee_history::{compute_fee_history_range, validate_reward_percentiles, FeeHistoryError};
use crate::fee_history_block::{
    block_fee_entry, block_reward_percentiles, next_block_fees, BaseFeeParamsKind, ForkCondition,
    HeaderFeeFields, RewardTxFields,
};
use crate::fee_history_result::FeeHistoryResult;
use crate::system_tx::{
    build_system_transactions, format_rpc_system_transactions_json, SpotTokenRegistry, SystemTxRow,
};
use crate::forwarder::{
    decode_raw_tx_hex, finish_forward_body, forward_url_for_selector, ForwardError, ForwardErrorKind,
    Response,
};
use crate::gas_price::{gas_price_quote, ParentGas};
use crate::limiter::{
    log_range_charge, log_scan_needs_permit, validate_log_filter_limits, ExpensiveCallLimiter,
    LimiterSelector, PermitOutcome, LOG_BLOCK_RANGE_ERROR, LOG_FILTER_LIMIT_ERROR,
    MAX_FILTER_ITEMS, MAX_LOG_BLOCK_RANGE, RATE_LIMITED_CODE, RATE_LIMITED_MESSAGE,
};

/// Code of the EthApiError `HeaderNotFound` arm (`0x5bdc158`, kind 7 with `.rodata` `0x452880`).
pub const BLOCK_NOT_FOUND_CODE: i32 = -32001;
use crate::method_router::{
    MethodRouter, EVM_RPC_CORE_METHODS, EVM_RPC_EXTRA_METHODS, EVM_RPC_WRITE_FORWARD_METHOD,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_SERVER_ERROR,
};

/// Maximum HTTP request body length enforced by `0x2e3da67` (`mov $0x100000, %esi` = 1 MiB).
pub const EVM_RPC_MAX_BODY_BYTES: usize = 0x10_0000;

/// Exact JSON-RPC 2.0 error strings observed in node #115 `.rodata`.
pub const MSG_PARSE_ERROR: &str = "Parse error";
pub const MSG_INVALID_REQUEST: &str = "Invalid request";
pub const MSG_METHOD_NOT_FOUND: &str = "Method not found";
pub const MSG_INVALID_PARAMS: &str = "Invalid params";
pub const MSG_INTERNAL_ERROR: &str = "Internal error";

/// HyperEVM chain IDs for Mainnet (`999` = `0x3e7`) and non-Mainnet/Testnet (`998` = `0x3e6`).
pub const HYPER_EVM_MAINNET_CHAIN_ID: u64 = 999;
pub const HYPER_EVM_TESTNET_CHAIN_ID: u64 = 998;

/// Node #115 EVM chain ID per ChainName (0x46f3eb0 -> 0x4345010: selector 7..=10 + 989).
pub const fn evm_chain_id_for(chain: ChainName) -> u64 {
    match chain {
        ChainName::Local => 996,
        ChainName::Sandbox => 997,
        ChainName::Testnet => HYPER_EVM_TESTNET_CHAIN_ID,
        ChainName::Mainnet => HYPER_EVM_MAINNET_CHAIN_ID,
    }
}

/// Minimal structured JSON value for zero-dependency offline JSON-RPC 2.0 parsing.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn get_field(&self, key: &str) -> Option<&JsonVal> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn as_u64_strict(&self) -> Option<u64> {
        match self {
            Self::Number(s) => s.parse::<u64>().ok(),
            Self::Str(s) => parse_hex_u64(s),
            _ => None,
        }
    }

    pub fn as_f64_strict(&self) -> Option<f64> {
        match self {
            Self::Number(s) => s.parse::<f64>().ok().filter(|v| v.is_finite()),
            _ => None,
        }
    }

    pub fn to_compact_json(&self) -> String {
        match self {
            Self::Null => "null".to_string(),
            Self::Bool(true) => "true".to_string(),
            Self::Bool(false) => "false".to_string(),
            Self::Number(n) => n.clone(),
            Self::Str(s) => json_quote(s),
            Self::Array(items) => {
                let mut out = String::from("[");
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    out.push_str(&item.to_compact_json());
                }
                out.push(']');
                out
            }
            Self::Object(entries) => {
                let mut out = String::from("{");
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    out.push_str(&json_quote(k));
                    out.push(':');
                    out.push_str(&v.to_compact_json());
                }
                out.push('}');
                out
            }
        }
    }
}

/// JSON-RPC error object returned by any handler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    /// Raw JSON of the error object's `data` member, when the target sets one.
    pub data: Option<String>,
}

impl RpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// An error object with a `data` member (`data` is raw JSON).
    pub fn with_data(code: i32, message: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data.into()),
        }
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(JSONRPC_INVALID_PARAMS, msg)
    }

    pub fn server(msg: impl Into<String>) -> Self {
        Self::new(JSONRPC_SERVER_ERROR, msg)
    }
}

/// Stored block metadata used by `eth_getBlockBy*`, `eth_feeHistory`, and `eth_gasPrice`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcBlock {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub is_big_block: bool,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub base_fee_per_gas: u64,
    /// Header blob fields read by the #115 fee-history body (`+0x10`, `+0x20` of a row).
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub tx_hashes: Vec<[u8; 32]>,
    /// Decoded rows in archive order, separate from ordinary transaction lookup.
    pub system_transactions: Vec<RpcTransaction>,
}

impl RpcBlock {
    /// Header fields of the fee-history body and tail; stored blocks always carry a base fee.
    pub fn fee_fields(&self) -> HeaderFeeFields {
        HeaderFeeFields {
            base_fee_per_gas: Some(self.base_fee_per_gas),
            gas_used: self.gas_used,
            gas_limit: self.gas_limit,
            blob_gas_used: self.blob_gas_used,
            excess_blob_gas: self.excess_blob_gas,
        }
    }
}

/// Stored transaction record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcTransaction {
    pub hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub block_number: u64,
    pub tx_index: u64,
    pub from: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub gas: u64,
    /// Legacy / EIP-2930 gas price; a u128, as the #115 builder reads 16 bytes at envelope
    /// `+0x40` / `+0x50` (`0x16c31b6`, RE-011-i3922-receipt-effective-price).
    pub gas_price: u128,
    pub nonce: u64,
    pub input: Vec<u8>,
    /// Fee caps of a dynamic-fee transaction (EIP-1559, EIP-4844, EIP-7702: tags 2, 3, 4);
    /// `None` for legacy and EIP-2930 transactions, whose receipt price is `gas_price`.
    pub dynamic_fee: Option<DynamicFee>,
    /// Blob versioned hash count of an EIP-4844 transaction (tag 3), the count the #115 receipt
    /// builder `0x16c1830` reads at transaction `+0xc0` (`0x16c1959`) to derive the receipt's
    /// `blobGasUsed` ([`receipt_blob_gas_used`]); `None` for every other transaction type, whose
    /// builder arms leave `blobGasUsed` `None` (RE-011-i3922-receipt-logs).
    pub blob_count: Option<u64>,
}

/// The two u128 fee caps the #115 receipt builder `0x16c1830` reads for transaction tags 2, 3
/// and 4 (max fee at envelope `+0x50`, priority fee at `+0x60`;
/// RE-011-i3922-receipt-effective-price).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicFee {
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
}

/// Stored log event record. The reply fields follow the #115 `Log` (0xd8 bytes) that the log
/// collector `0x16bffa0` builds and the writer `0x299e070` serializes
/// (RE-011-i3922-log-json): `tx_hash` is absent when the receipt index has no transaction,
/// `block_timestamp` is set by the `eth_getLogs` scan from the block header and `removed` is
/// always `false` there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcLog {
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub tx_hash: Option<[u8; 32]>,
    pub tx_index: u64,
    pub log_index: u64,
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
    pub block_timestamp: Option<u64>,
    pub removed: bool,
}

/// Stored transaction receipt record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcReceipt {
    pub tx_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub block_number: u64,
    pub tx_index: u64,
    pub status: u8,
    pub gas_used: u64,
    /// `blobGasPrice`. On #115 the receipt replies never carry it: the assembler `0x171f7e0`
    /// passes the builder a zeroed `Option` of blob parameters (`0x171fa5f..0x171fa6f`), so
    /// `0x16c1978` always stores `None` (`0x16c1a07`). The writer still skips `None` at `0x299de29`.
    pub blob_gas_price: Option<u128>,
    pub cumulative_gas_used: u64,
    pub logs: Vec<RpcLog>,
    /// Receipt type byte (`+0x21` of the 40-byte row), written first as `type`
    /// (RE-011-i3922-receipt-logs: `0x0` legacy, `0x1` EIP-2930, `0x2` EIP-1559, `0x3` EIP-4844,
    /// `0x4` EIP-7702).
    pub tx_type: u8,
}

/// Resolved block selector for backend queries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolvedBlock {
    Number(u64),
    Hash([u8; 32]),
}

/// Complete state & execution backend backing all 29 node #115 EVM JSON-RPC methods.
#[derive(Clone, Debug)]
pub struct InMemoryEvmRpcBackend {
    pub chain: ChainName,
    pub syncing: bool,
    pub priority_fee_wei: u64,
    pub state: EvmStateAdapter,
    pub blocks_by_number: BTreeMap<u64, RpcBlock>,
    pub hash_to_number: BTreeMap<[u8; 32], u64>,
    pub transactions: BTreeMap<[u8; 32], RpcTransaction>,
    pub receipts: BTreeMap<[u8; 32], RpcReceipt>,
    pub logs: Vec<RpcLog>,
    pub big_block_users: BTreeSet<[u8; 20]>,
    forward_replies: VecDeque<Response>,
    pub forwarded_raw_txs: Vec<Vec<u8>>,
    pub call_result_override: Option<Result<Vec<u8>, String>>,
    pub estimate_gas_override: Option<Result<u64, String>>,
    /// Units `eth_getLogs` charged to the client's range limiter (`0x2502740`), oldest first.
    pub log_range_charges: Vec<u64>,
    /// Offline answer of that limiter: `true` rejects every charge (`rate limited`, -32005).
    pub reject_log_range_charges: bool,
    /// Base-fee parameter kind of the chain spec, resolved for the fee-history next-block base
    /// fee by the lookup `0x2a212d6..0x2a21414` at the last block's timestamp. Default:
    /// [`BaseFeeParamsKind::HYPEREVM`], the constant (8, 2) of all four #115 chain specs.
    pub base_fee_params: BaseFeeParamsKind,
    /// Hardfork activation conditions a variable kind consults. The constant kind never reads
    /// them; the default is empty (the #115 constructor's fork map is not reconstructed here).
    pub fork_conditions: BTreeMap<String, ForkCondition>,
    /// Spot token contract registry consulted by `#115` `0x232dff0` -> `0x29ba3d0` -> `0x2a35640`
    /// when deriving senders for non-empty-input system transactions with `from: None`.
    pub spot_token_registry: SpotTokenRegistry,
    /// Optional stored wire-form system transaction rows per block height. When present for a
    /// block, `eth_getSystemTxsByBlock{Number,Hash}` projects them through `#115` `0x232dff0` +
    /// `0x255bc60` instead of the legacy pre-decoded `RpcBlock.system_transactions` fallback.
    pub system_tx_wires_by_block: BTreeMap<u64, Vec<SystemTxRow>>,
}

impl InMemoryEvmRpcBackend {
    /// Supply an offline completion for the next admitted forward. A malformed
    /// reply occupies one slot. Reconstruction boundaries leave the queue intact.
    pub fn queue_forward_body(&mut self, body: &str) -> Result<(), Finished<SelectionError>> {
        self.forward_replies.push_back(finish_forward_body(body)?);
        Ok(())
    }

    pub fn new(chain: ChainName) -> Self {
        Self {
            chain,
            syncing: false,
            priority_fee_wei: 0,
            state: EvmStateAdapter::new(),
            blocks_by_number: BTreeMap::new(),
            hash_to_number: BTreeMap::new(),
            transactions: BTreeMap::new(),
            receipts: BTreeMap::new(),
            logs: Vec::new(),
            big_block_users: BTreeSet::new(),
            forward_replies: VecDeque::new(),
            forwarded_raw_txs: Vec::new(),
            call_result_override: None,
            estimate_gas_override: None,
            log_range_charges: Vec::new(),
            reject_log_range_charges: false,
            base_fee_params: BaseFeeParamsKind::HYPEREVM,
            fork_conditions: BTreeMap::new(),
            spot_token_registry: SpotTokenRegistry::default(),
            system_tx_wires_by_block: BTreeMap::new(),
        }
    }

    pub fn insert_block(&mut self, block: RpcBlock) {
        self.hash_to_number.insert(block.hash, block.number);
        self.blocks_by_number.insert(block.number, block);
    }

    /// Store raw `#115` `SystemTxRow` records for `block_number` so
    /// `eth_getSystemTxsByBlock{Number,Hash}` projects them through `0x232dff0` + `0x255bc60`.
    pub fn insert_block_system_tx_wires(&mut self, block_number: u64, rows: Vec<SystemTxRow>) {
        self.system_tx_wires_by_block.insert(block_number, rows);
    }

    /// Format system transactions for `block`, preferring `#115` `0x232dff0` wire projection when
    /// wire rows are stored for `block.number`.
    #[must_use]
    pub fn format_block_system_txs(&self, block: &RpcBlock) -> String {
        if let Some(rows) = self.system_tx_wires_by_block.get(&block.number) {
            let built = build_system_transactions(
                block.number,
                block.hash,
                rows,
                &self.spot_token_registry,
            );
            format_rpc_system_transactions_json(&built)
        } else {
            format_system_transactions(block)
        }
    }

    pub fn insert_tx_and_receipt(&mut self, tx: RpcTransaction, receipt: RpcReceipt) {
        for log in &receipt.logs {
            self.logs.push(log.clone());
        }
        self.transactions.insert(tx.hash, tx);
        self.receipts.insert(receipt.tx_hash, receipt);
    }

    pub fn latest_block_number(&self) -> u64 {
        self.blocks_by_number.keys().next_back().copied().unwrap_or(0)
    }

    pub fn latest_parent_gas(&self, big_block: bool) -> Option<ParentGas> {
        self.blocks_by_number
            .values()
            .rev()
            .find(|b| b.is_big_block == big_block)
            .map(|b| ParentGas {
                gas_used: b.gas_used,
                gas_limit: b.gas_limit,
                base_fee_per_gas: b.base_fee_per_gas,
            })
    }

    /// The #115 block-at read `0x2a0bf50` as `eth_getBlockByNumber` (`0x2a24880` -> materializer
    /// `0x2a0b330`) and `eth_getBlockReceipts` (`0x2a238e0`) await it
    /// (RE-011-i3922-block-number-missing). `pending` is `Ok(None)` without a read
    /// (`0x2a0c265`); every other selector reads its height with no comparison against the head,
    /// and a block that cannot be read there is [`invalid_block_height`] (-32603), not `null`.
    pub fn read_block_115(&self, selector: crate::block_read::BlockSelector) -> Result<Option<&RpcBlock>, RpcError> {
        let Some(height) = selector.height(self.latest_block_number()) else {
            return Ok(None);
        };
        self.blocks_by_number.get(&height).map(Some).ok_or_else(|| invalid_block_height(height))
    }

    /// The #115 by-hash handlers `eth_getBlockByHash` (`0x2a23350`),
    /// `eth_getSystemTxsByBlockHash` (`0x2a28300`), `eth_getBlockTransactionCountByHash`
    /// (`0x2a28c80`) and `eth_getTransactionByBlockHashAndIndex` (`0x2a29760`) look the hash up
    /// through `0x2698b20`; anything but Some is their pending/None result, so an unknown hash is
    /// `null`. A known hash becomes `Number(n)` and the same awaits as the by-number methods read
    /// it through `0x2a0bf50`, so a block missing at `n` is -32603 (RE-011-i3922-block-hash-missing).
    pub fn block_by_hash_115(&self, hash: &[u8; 32]) -> Result<Option<&RpcBlock>, RpcError> {
        match self.hash_to_number.get(hash) {
            Some(&number) => self.read_block_115(crate::block_read::BlockSelector::Number(number)),
            None => Ok(None),
        }
    }

    // Positional number visitors pass decoded text directly to 0x143e0e0,
    // including 66-byte strings. Only BlockId visitors divert those to hashes.
    // eth_getBlockTransactionCountByNumber (0x2a29310 -> 0x2a0c2d0), eth_getSystemTxsByBlockNumber
    // (0x2a288e0 -> 0x2a0b970) and eth_getTransactionByBlockNumberAndIndex (0x2a29d30 -> 0x2a0c920)
    // all await the block-at read 0x2a0bf50 and convert its store error 0x27 through 0x1705060,
    // so a missing height is -32603 and pending null here too (RE-011-i3922-block-number-siblings).
    fn archive_block(&self, param: &JsonVal) -> Result<Option<&RpcBlock>, RpcError> {
        let selector = param
            .as_str()
            .and_then(|text| parse_number_text(text).ok())
            .and_then(crate::block_read::BlockSelector::from_number)
            .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
        self.read_block_115(selector)
    }

    pub fn resolve_block_param(&self, param: &JsonVal) -> Result<u64, RpcError> {
        // EIP-1898 object form: {"blockHash": "0x..", "requireCanonical": bool}.
        // Alloy/reth BlockId deserializes this arm alongside the string arm, so
        // eth_call (and the sibling state reads sharing this resolver) must
        // accept it instead of replying -32602 to a spec-valid block selector.
        if let JsonVal::Object(_) = param {
            // {"blockNumber": "0x.."} arm (mutually exclusive with blockHash).
            if let Some(number_val) = param.get_field("blockNumber") {
                if param.get_field("blockHash").is_some()
                    || param.get_field("requireCanonical").is_some()
                {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                }
                let number_text = number_val
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                let BlockIdText::Number(sel) = parse_block_id_text(number_text)
                    .map_err(|_| RpcError::invalid_params(MSG_INVALID_PARAMS))?
                else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                return Ok(self.resolve_number_selector(sel));
            }
            let hash_text = param
                .get_field("blockHash")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
            // requireCanonical is an optional boolean: null is not a bool.
            let require_canonical = match param.get_field("requireCanonical") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
            };
            let BlockIdText::Hash(h) = parse_block_id_text(hash_text)
                .map_err(|_| RpcError::invalid_params(MSG_INVALID_PARAMS))?
            else {
                return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
            };
            let number = self
                .hash_to_number
                .get(&h)
                .copied()
                .ok_or_else(|| RpcError::invalid_params("unknown block hash"))?;
            if require_canonical
                && self.blocks_by_number.get(&number).map_or(true, |b| b.hash != h)
            {
                return Err(RpcError::invalid_params("block is not canonical"));
            }
            return Ok(number);
        }
        let Some(text) = param.as_str() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        let parsed =
            parse_block_id_text(text).map_err(|_| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
        match parsed {
            BlockIdText::Hash(h) => self
                .hash_to_number
                .get(&h)
                .copied()
                .ok_or_else(|| RpcError::invalid_params("unknown block hash")),
            BlockIdText::Number(sel) => Ok(self.resolve_number_selector(sel)),
        }
    }

    pub fn resolve_number_selector(&self, sel: NumberSelector) -> u64 {
        // Node #115 0x143e0e0 tags: 0=latest, 1=finalized, 2=safe, 3=earliest, 4=pending, 5=number.
        match sel.raw_mode {
            3 => 0, // earliest
            5 => sel.number.unwrap_or(0),
            _ => self.latest_block_number(),
        }
    }
}

/// Complete node #115 EVM JSON-RPC server combining `MethodRouter`, `ExpensiveCallLimiter`,
/// `EVM_RPC_MAX_BODY_BYTES`, and all 29 method handlers.
#[derive(Clone, Debug)]
pub struct EvmRpcServer {
    pub router: MethodRouter<&'static str>,
    pub limiter: ExpensiveCallLimiter,
    pub backend: InMemoryEvmRpcBackend,
}

impl EvmRpcServer {
    pub fn new(backend: InMemoryEvmRpcBackend, limiter: ExpensiveCallLimiter) -> Self {
        let mut router = MethodRouter::new();
        for m in EVM_RPC_CORE_METHODS {
            let _ = router.register(m, m);
        }
        for m in EVM_RPC_EXTRA_METHODS {
            let _ = router.register(m, m);
        }
        let _ = router.register(EVM_RPC_WRITE_FORWARD_METHOD, EVM_RPC_WRITE_FORWARD_METHOD);
        Self {
            router,
            limiter,
            backend,
        }
    }

    /// Process raw HTTP POST body bytes and return `(http_status_code, json_response_body)`.
    /// Enforces the node #115 `0x100000` (1 MiB) body cap (`0x2e3da67`), JSON-RPC 2.0
    /// single & batch semantics, and exact node #115 error envelopes.
    pub fn handle_http_body(&mut self, body: &[u8]) -> (u16, String) {
        if body.len() > EVM_RPC_MAX_BODY_BYTES {
            return (
                413,
                error_envelope("null", JSONRPC_INVALID_REQUEST, "Request body too large"),
            );
        }
        let Ok(text) = std::str::from_utf8(body) else {
            return (200, error_envelope("null", JSONRPC_PARSE_ERROR, MSG_PARSE_ERROR));
        };
        let Ok((val, params_source)) = parse_requests(text) else {
            return (200, error_envelope("null", JSONRPC_PARSE_ERROR, MSG_PARSE_ERROR));
        };

        match val {
            JsonVal::Array(items) => {
                if items.is_empty() {
                    return (
                        200,
                        error_envelope("null", JSONRPC_INVALID_REQUEST, MSG_INVALID_REQUEST),
                    );
                }
                let mut out = String::from("[");
                for (idx, item) in items.into_iter().enumerate() {
                    if idx != 0 {
                        out.push(',');
                    }
                    out.push_str(&self.handle_single_value(&item, params_source[idx]));
                }
                out.push(']');
                (200, out)
            }
            JsonVal::Object(_) => (200, self.handle_single_value(&val, params_source[0])),
            _ => (
                200,
                error_envelope("null", JSONRPC_INVALID_REQUEST, MSG_INVALID_REQUEST),
            ),
        }
    }

    fn handle_single_value(&mut self, req: &JsonVal, params_source: ParamsSource<'_>) -> String {
        let JsonVal::Object(_) = req else {
            return error_envelope("null", JSONRPC_INVALID_REQUEST, MSG_INVALID_REQUEST);
        };
        let id_json = match req.get_field("id") {
            Some(v @ (JsonVal::Null | JsonVal::Number(_) | JsonVal::Str(_))) => v.to_compact_json(),
            None => "null".to_string(),
            Some(_) => {
                return error_envelope("null", JSONRPC_INVALID_REQUEST, MSG_INVALID_REQUEST);
            }
        };
        if let Some(ver) = req.get_field("jsonrpc") {
            if ver.as_str() != Some("2.0") {
                return error_envelope(&id_json, JSONRPC_INVALID_REQUEST, MSG_INVALID_REQUEST);
            }
        }
        let Some(method_name) = req.get_field("method").and_then(JsonVal::as_str) else {
            return error_envelope(&id_json, JSONRPC_INVALID_REQUEST, MSG_INVALID_REQUEST);
        };
        let method = self.router.get(method_name).copied();
        let supplied = req.get_field("params");
        if matches!(method, Ok(EVM_RPC_WRITE_FORWARD_METHOD)) {
            // 0x16b3fb8 collapses only the two bytes "[]". A missing slice
            // takes the same 0x173f7f8 constructor with quoted error data.
            if supplied.is_none() || params_source.raw == b"[]" {
                return Self::forward_response(
                    &id_json,
                    Response::Error {
                        tag: 1,
                        category: 5,
                        code: JSONRPC_INVALID_PARAMS,
                        message: MSG_INVALID_PARAMS.as_bytes().to_vec(),
                        data: Some(br#""No more params""#.to_vec()),
                    },
                );
            }
            return self
                .handle_forward(&id_json, supplied, params_source)
                .unwrap_or_else(|err| error_envelope(&id_json, err.code, &err.message));
        }

        let result = if matches!(method, Ok("eth_feeHistory")) {
            self.handle_fee_history(supplied)
        } else if matches!(method, Ok("eth_getStorageAt"))
            && matches!(supplied, Some(JsonVal::Object(_)))
        {
            self.handle_storage_named(supplied.unwrap())
        } else {
            let Ok(canonical_method) = method else {
                return error_envelope(&id_json, JSONRPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND);
            };
            let mut owned_params: Vec<JsonVal> = Vec::new();
            let params: &[JsonVal] = match supplied {
                None | Some(JsonVal::Null) => &[],
                Some(JsonVal::Array(arr)) => arr.as_slice(),
                // #115 simulation visitor (RE-011-i3922-eth-call-visitor) takes a
                // named map as well as the positional array: `request`, `block_id`,
                // state/block overrides. Reuse the typed positional read.
                Some(JsonVal::Object(fields))
                    if matches!(canonical_method, "eth_call" | "eth_estimateGas") =>
                {
                    match named_sim_params(canonical_method, fields) {
                        Some(values) => {
                            owned_params = values;
                            &owned_params
                        }
                        None => {
                            return error_envelope(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                MSG_INVALID_PARAMS,
                            )
                        }
                    }
                }
                Some(JsonVal::Object(fields)) => {
                    // #115 single-field map visitors retain one decoded
                    // value and skip unrelated values. Reuse the typed positional read.
                    let key = match canonical_method {
                        "eth_getBlockTransactionCountByNumber" | "eth_getSystemTxsByBlockNumber" => "number",
                        // 0x1ec4460, 0x1e6e3c0, 0x1e74760 and 0x1f16510
                        "eth_getBlockTransactionCountByHash" | "eth_getSystemTxsByBlockHash"
                        | "eth_getTransactionByHash" | "eth_getTransactionReceipt" => "hash",
                        _ => return error_envelope(&id_json, JSONRPC_INVALID_PARAMS, MSG_INVALID_PARAMS),
                    };
                    let mut values = fields.iter().filter(|(name, _)| name == key);
                    match (values.next(), values.next()) {
                        (Some((_, value)), None) => std::slice::from_ref(value),
                        _ => return error_envelope(&id_json, JSONRPC_INVALID_PARAMS, MSG_INVALID_PARAMS),
                    }
                }
                Some(_) => {
                    return error_envelope(&id_json, JSONRPC_INVALID_PARAMS, MSG_INVALID_PARAMS);
                }
            };
            self.dispatch_method(canonical_method, params)
        };

        match result {
            Ok(result_json) => format!(r#"{{"jsonrpc":"2.0","id":{id_json},"result":{result_json}}}"#),
            Err(err) => match err.data {
                Some(data) => format!(
                    r#"{{"jsonrpc":"2.0","id":{id_json},"error":{{"code":{},"message":{},"data":{data}}}}}"#,
                    err.code,
                    json_quote(&err.message)
                ),
                None => error_envelope(&id_json, err.code, &err.message),
            },
        }
    }

    fn handle_forward(
        &mut self,
        id: &str,
        params: Option<&JsonVal>,
        source: ParamsSource<'_>,
    ) -> Result<String, RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let value = match params {
            Some(JsonVal::Array(args)) => args.first().ok_or_else(invalid)?,
            Some(JsonVal::Object(fields)) => {
                let Some((_, first)) = fields.iter().find(|(key, _)| key == "bytes") else {
                    // 0x1700a96 consumes the brace before 0x1707fbc fixes the position.
                    let error = node115_raw_response_translation::invalid_params_at(
                        "missing field `bytes`",
                        source.raw,
                    );
                    return Ok(Self::forward_response(id, error));
                };
                first
            }
            _ => return Err(invalid()),
        };
        // 0x1707b30 exits on a bad first value before scanning another key.
        let raw = match forward_bytes(value) {
            Ok(bytes) => bytes,
            Err(failure) => {
                let (detail, prefix) = match failure {
                    // 0x16ef3e8 retains the decoded string, even on odd length.
                    ForwardBytesError::Hex(text) => (
                        format!("invalid value: string {text:?}, expected a valid hex string"),
                        source.argument_prefix,
                    ),
                    ForwardBytesError::Item(index, detail) => {
                        (detail, source.through_item(index).ok_or_else(invalid)?)
                    }
                    ForwardBytesError::Argument(kind) => (
                        format!("invalid type: {kind}, expected {EXPECTED_FORWARD_BYTES}"),
                        source.through_argument().ok_or_else(invalid)?,
                    ),
                    ForwardBytesError::Other => return Err(invalid()),
                };
                let error = node115_raw_response_translation::invalid_params_at(&detail, prefix);
                return Ok(Self::forward_response(id, error));
            }
        };
        if let Some(prefix) = source.duplicate {
            let error = node115_raw_response_translation::invalid_params_at(
                "duplicate field `bytes`",
                prefix,
            );
            return Ok(Self::forward_response(id, error));
        }
        let local = |err: ForwardError| RpcError::new(err.jsonrpc_code, err.message());
        forward_url_for_selector(self.backend.chain as u8).map_err(local)?;
        self.backend.forwarded_raw_txs.push(raw);

        // The offline backend models an absent reply as a failed send.
        // At 0x16b4190 the result comes from the poll, never from local tx bytes.
        let response = self
            .backend
            .forward_replies
            .pop_front()
            .ok_or_else(|| local(ForwardError::new(ForwardErrorKind::UnableToSend)))?;
        Ok(Self::forward_response(id, response))
    }

    fn forward_response(id: &str, response: Response) -> String {
        match response {
            Response::Success { hash, .. } => format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":"{}"}}"#,
                encode_0x_bytes(&hash)
            ),
            Response::Error {
                code, message, data, ..
            } => {
                // 0x17027d0 quotes the message but writes present data as raw JSON.
                let text = String::from_utf8(message).expect("decoded JSON string");
                let quoted = encode_selected(&Data::String(text)).expect("string writer");
                let message = std::str::from_utf8(&quoted).expect("quoted UTF-8");
                let mut out = format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":{message}"#
                );
                if let Some(bytes) = data {
                    out.push_str(r#","data":"#);
                    out.push_str(std::str::from_utf8(&bytes).expect("serialized JSON"));
                }
                out.push_str("}}");
                out
            }
        }
    }

    fn dispatch_method(&mut self, method: &str, params: &[JsonVal]) -> Result<String, RpcError> {
        match method {
            "eth_blockNumber" => Ok(format!(r#""{:#x}""#, self.backend.latest_block_number())),
            "eth_chainId" => Ok(format!(r#""{:#x}""#, evm_chain_id_for(self.backend.chain))),
            "net_version" => Ok(format!(r#""{}""#, evm_chain_id_for(self.backend.chain))),
            "web3_clientVersion" => Ok(json_quote(&format!(
                "hyperliquid evm {:?}",
                self.backend.chain
            ))),
            "eth_syncing" => Ok(if self.backend.syncing {
                "true".to_string()
            } else {
                "false".to_string()
            }),
            "eth_gasPrice" => {
                let quote = gas_price_quote(self.backend.latest_parent_gas(false))
                    .ok_or_else(|| RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR))?;
                Ok(format!(r#""{quote:#x}""#))
            }
            "eth_bigBlockGasPrice" => {
                let quote = gas_price_quote(self.backend.latest_parent_gas(true))
                    .ok_or_else(|| RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR))?;
                Ok(format!(r#""{quote:#x}""#))
            }
            "eth_maxPriorityFeePerGas" => Ok(format!(r#""{:#x}""#, self.backend.priority_fee_wei)),
            "eth_usingBigBlocks" => {
                let addr = parse_address_param(params.first())?;
                Ok(if self.backend.big_block_users.contains(&addr) {
                    "true".to_string()
                } else {
                    "false".to_string()
                })
            }
            "eth_getBalance" => {
                let addr = parse_address_param(params.first())?;
                if let Some(blk) = params.get(1) {
                    let _ = self.backend.resolve_block_param(blk)?;
                }
                let bal = self.backend.state.account(&addr).map_or(0, |a| a.balance);
                Ok(format!(r#""{bal:#x}""#))
            }
            "eth_getTransactionCount" => {
                let addr = parse_address_param(params.first())?;
                if let Some(blk) = params.get(1) {
                    let _ = self.backend.resolve_block_param(blk)?;
                }
                let nonce = self.backend.state.account(&addr).map_or(0, |a| a.nonce);
                Ok(format!(r#""{nonce:#x}""#))
            }
            "eth_getCode" => {
                let addr = parse_address_param(params.first())?;
                if let Some(blk) = params.get(1) {
                    let _ = self.backend.resolve_block_param(blk)?;
                }
                let code = self.backend.state.code_at(&addr).unwrap_or(&[]);
                Ok(json_quote(&encode_0x_bytes(code)))
            }
            "eth_getStorageAt" => {
                let addr = parse_address_param(params.first())?;
                let slot = parse_slot_param(params.get(1))?;
                if let Some(blk) = params.get(2) {
                    let _ = self.backend.resolve_block_param(blk)?;
                }
                let val = self.backend.state.storage_peek(&addr, &slot);
                Ok(json_quote(&encode_0x_bytes(&val)))
            }
            "eth_getBlockByNumber" => {
                let Some(blk_param) = params.first() else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                let full_txs = match params.get(1) {
                    None => false,
                    Some(v) => v
                        .as_bool()
                        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
                };
                let selector = blk_param
                    .as_str()
                    .and_then(|text| parse_number_text(text).ok())
                    .and_then(crate::block_read::BlockSelector::from_number)
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                Ok(match self.backend.read_block_115(selector)? {
                    Some(b) => self.format_block_json(b, full_txs),
                    None => "null".to_string(),
                })
            }
            "eth_getBlockByHash" => {
                let hash = parse_hash32_param(params.first())?;
                let full_txs = match params.get(1) {
                    None => false,
                    Some(v) => v
                        .as_bool()
                        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
                };
                Ok(match self.backend.block_by_hash_115(&hash)? {
                    Some(b) => self.format_block_json(b, full_txs),
                    None => "null".to_string(),
                })
            }
            "eth_getBlockTransactionCountByNumber" => {
                let Some(blk_param) = params.first() else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                Ok(match self.backend.archive_block(blk_param)? {
                    Some(b) => format!(r#""{:#x}""#, b.tx_hashes.len()),
                    None => "null".to_string(),
                })
            }
            "eth_getBlockTransactionCountByHash" => {
                let hash = parse_single_hash_param(params.first())?;
                Ok(match self.backend.block_by_hash_115(&hash)? {
                    Some(b) => format!(r#""{:#x}""#, b.tx_hashes.len()),
                    None => "null".to_string(),
                })
            }
            "eth_getTransactionByHash" => {
                let hash = parse_single_hash_param(params.first())?;
                Ok(match self.backend.transactions.get(&hash) {
                    Some(tx) => {
                        let base = self.backend.blocks_by_number.get(&tx.block_number)
                            .filter(|b| b.hash == tx.block_hash)
                            .map(|b| b.base_fee_per_gas);
                        format_tx_json(tx, base)
                    }
                    None => "null".to_string(),
                })
            }
            "eth_getTransactionByBlockNumberAndIndex" => {
                let Some(blk_param) = params.first() else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                // Both positional parameters are decoded before the handler reads the block.
                let idx = params
                    .get(1)
                    .and_then(JsonVal::as_u64_strict)
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?
                    as usize;
                let block = self.backend.archive_block(blk_param)?;
                let tx = block
                    .and_then(|b| b.tx_hashes.get(idx))
                    .and_then(|h| self.backend.transactions.get(h));
                Ok(match tx {
                    Some(t) => format_tx_json(t, block.map(|b| b.base_fee_per_gas)),
                    None => "null".to_string(),
                })
            }
            "eth_getTransactionByBlockHashAndIndex" => {
                let hash = parse_hash32_param(params.first())?;
                let idx = params
                    .get(1)
                    .and_then(JsonVal::as_u64_strict)
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?
                    as usize;
                let block = self.backend.block_by_hash_115(&hash)?;
                let tx = block
                    .and_then(|b| b.tx_hashes.get(idx))
                    .and_then(|h| self.backend.transactions.get(h));
                Ok(match tx {
                    Some(t) => format_tx_json(t, block.map(|b| b.base_fee_per_gas)),
                    None => "null".to_string(),
                })
            }
            "eth_getTransactionReceipt" => {
                let hash = parse_single_hash_param(params.first())?;
                Ok(match self.backend.receipts.get(&hash) {
                    Some(r) => self.backend.receipt_reply(r)?.unwrap_or_else(|| "null".to_string()),
                    None => "null".to_string(),
                })
            }
            "eth_getBlockReceipts" => {
                let Some(blk_param) = params.first() else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                // #115 0x2a238e0 resolves the BlockId itself before the block-at read
                // (RE-011-i3922-block-number-missing): an unknown hash (0x2698b20 not 1,
                // 0x2a23cc9) and `pending` (0x6014b4 entry 4) reply null; latest, safe and
                // finalized take the head, earliest 0, and the read of that height through
                // 0x2a0bf50 (0x2a23d76) turns a missing block into -32603 (0x2a23ea8).
                let Some(text) = blk_param.as_str() else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                let selector = match parse_block_id_text(text)
                    .map_err(|_| RpcError::invalid_params(MSG_INVALID_PARAMS))?
                {
                    BlockIdText::Hash(h) => match self.backend.hash_to_number.get(&h) {
                        Some(&n) => crate::block_read::BlockSelector::Number(n),
                        None => return Ok("null".to_string()),
                    },
                    BlockIdText::Number(sel) => crate::block_read::BlockSelector::from_number(sel)
                        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
                };
                let Some(blk) = self.backend.read_block_115(selector)? else {
                    return Ok("null".to_string());
                };
                // #115 0x2a238e0 zips the block's transactions with its receipt rows, enumerates
                // from 0 and maps each pair through 0x294cfc0, which hands the assembler the
                // transaction hash, the position as index and the block record's hash, number,
                // base fee and timestamp (RE-011-i3922-block-receipts-mapper). The stored
                // receipt's own locator fields are therefore not used here. A transaction
                // without a stored receipt has no #115 counterpart (the lists are parallel); it
                // is skipped and the others keep their block position (assumption).
                let mut replies = Vec::new();
                for (index, hash) in blk.tx_hashes.iter().enumerate() {
                    let Some(r) = self.backend.receipts.get(hash) else {
                        continue;
                    };
                    let located = RpcReceipt {
                        tx_hash: *hash,
                        block_hash: blk.hash,
                        block_number: blk.number,
                        tx_index: index as u64,
                        ..r.clone()
                    };
                    replies.extend(self.backend.receipt_reply(&located)?);
                }
                let out = format!("[{}]", replies.join(","));
                Ok(out)
            }
            "eth_getSystemTxsByBlockNumber" => {
                let Some(blk_param) = params.first() else {
                    return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
                };
                let Some(blk) = self.backend.archive_block(blk_param)? else {
                    return Ok("null".to_string());
                };
                Ok(self.backend.format_block_system_txs(blk))
            }
            "eth_getSystemTxsByBlockHash" => {
                let hash = parse_single_hash_param(params.first())?;
                let Some(blk) = self.backend.block_by_hash_115(&hash)? else {
                    return Ok("null".to_string());
                };
                Ok(self.backend.format_block_system_txs(blk))
            }
            "eth_call" => self.handle_eth_call(params),
            "eth_estimateGas" => self.handle_eth_estimate_gas(params),
            "eth_getLogs" => self.handle_eth_get_logs(params),
            _ => Err(RpcError::new(JSONRPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND)),
        }
    }

    /// Object-form admission from #115 0x1f4f442..0x1f4f79b.
    fn handle_storage_named(&self, params: &JsonVal) -> Result<String, RpcError> {
        let JsonVal::Object(fields) = params else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        let (address, index, block) = storage_named::storage_named_fields(fields)
            .map_err(|_| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
        let address = parse_address_param(Some(address))?;
        let slot = parse_slot_param(Some(index))?;
        // 0x22a8dc7 returns None (tag 2) for null; presence is retained above
        // until duplicate checking finishes, like the native tag-3 sentinel.
        if let Some(block) = block.filter(|value| !matches!(value, JsonVal::Null)) {
            let _ = self.backend.resolve_block_param(block)?;
        }
        let value = self.backend.state.storage_peek(&address, &slot);
        Ok(json_quote(&encode_0x_bytes(&value)))
    }

    fn handle_fee_history(&self, params: Option<&JsonVal>) -> Result<String, RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let [count, newest, rewards] = match params {
            Some(JsonVal::Array(args)) => [args.first(), args.get(1), args.get(2)],
            Some(JsonVal::Object(fields)) => {
                // #115 0x1e52a73 checks for a duplicate before 0x1e52d54 folds
                // missing rewards into null. Keep Some(Null) until the map ends.
                let mut args = [None; 3];
                for (key, value) in fields {
                    let index = match key.as_str() {
                        "block_count" | "blockCount" => 0,
                        "newest_block" | "newestBlock" => 1,
                        "reward_percentiles" | "rewardPercentiles" => 2,
                        _ => continue,
                    };
                    if args[index].replace(value).is_some() {
                        return Err(invalid());
                    }
                }
                args
            }
            _ => return Err(invalid()),
        };
        let block_count = count.and_then(fee_history_count).ok_or_else(invalid)?;
        let newest_str = newest.and_then(JsonVal::as_str).ok_or_else(invalid)?;
        // #115 0x143e0ed folds ASCII case before matching both tags and the 0x prefix.
        let newest_sel =
            parse_number_text(&newest_str.to_ascii_lowercase()).map_err(|_| invalid())?;
        let percentiles: Option<Vec<f64>> = match rewards {
            None | Some(JsonVal::Null) => None,
            Some(JsonVal::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(item.as_f64_strict().ok_or_else(invalid)?);
                }
                Some(out)
            }
            Some(_) => return Err(invalid()),
        };

        // #115 0x2a1fe6b: after decoding, zero skips validation and returns no reward field.
        if block_count == 0 {
            return Ok(FeeHistoryResult::default().to_string());
        }
        if let Some(values) = &percentiles {
            validate_reward_percentiles(values).map_err(fee_history_error)?;
        }

        let latest = self.backend.latest_block_number();
        let range_opt = compute_fee_history_range(block_count, newest_sel, latest)
            .map_err(fee_history_error)?;

        let mut res = FeeHistoryResult {
            reward: percentiles.as_ref().map(|_| Vec::new()),
            ..FeeHistoryResult::default()
        };
        if let Some(range) = range_opt.filter(|range| range.count > 0) {
            res.oldest_block = range.oldest_block;
            // #115 reads the range before any per-block work: the scan 0x2698000 returns one
            // row per stored, decodable height in `oldest..=newest` and skips the rest, the
            // reader 0x2a0acc0 compares the row count with `newest - oldest + 1` (0x2a0b0ec)
            // and the future compares it again with the block count (0x2a205d0). Either
            // mismatch yields tag 9, so one missing block rejects the whole request
            // (RE-011-node115-fee-history-range-rows).
            let rows: Vec<&RpcBlock> = (range.oldest_block..=range.newest_block)
                .filter_map(|h| self.backend.blocks_by_number.get(&h))
                .collect();
            if rows.len() as u64 != range.count {
                return Err(fee_history_error(FeeHistoryError::InvalidBlockRange));
            }
            let mut last = None;
            for blk in rows {
                // Per-block body 0x2a20b22..0x2a20d0f, then the reward window.
                let header = blk.fee_fields();
                let entry = block_fee_entry(&header);
                res.base_fee_per_gas.push(entry.base_fee_per_gas);
                res.gas_used_ratio.push(entry.gas_used_ratio);
                res.base_fee_per_blob_gas.push(entry.base_fee_per_blob_gas);
                res.blob_gas_used_ratio.push(entry.blob_gas_used_ratio);
                if let (Some(rows), Some(pcts)) = (res.reward.as_mut(), percentiles.as_ref()) {
                    rows.push(fee_history_rewards(&self.backend, blk, pcts)?);
                }
                last = Some((header, blk.timestamp));
            }
            // Chain-spec lookup 0x2a212d6..0x2a21414 at the last block's timestamp (row
            // +0x238), then the tail 0x2a21414..0x2a21574. The native code panics where
            // `next_block_fees` returns an error; that outcome is reported as an internal
            // error here (assumption: the panic response is not reconstructed).
            if let Some((last, timestamp)) = last {
                let params = self
                    .backend
                    .base_fee_params
                    .at_timestamp(&self.backend.fork_conditions, timestamp);
                let next = next_block_fees(&last, params)
                    .map_err(|_| RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR))?;
                res.base_fee_per_gas.push(next.base_fee_per_gas);
                res.base_fee_per_blob_gas.push(next.base_fee_per_blob_gas);
            }
        }
        Ok(res.to_string())
    }

    /// A call object is only valid on the chain its `chainId` names (alloy
    /// `TransactionRequest.chain_id`, as `eth_chainId` reports it): a supplied
    /// value for another chain is invalid params, not a call to execute here.
    /// Absent/`null` leaves the node's chain implied.
    fn validate_call_chain_id(&self, obj: &JsonVal) -> Result<(), RpcError> {
        match obj.get_field("chainId") {
            None | Some(JsonVal::Null) => Ok(()),
            Some(value) if value.as_u64_strict() == Some(evm_chain_id_for(self.backend.chain)) => {
                Ok(())
            }
            Some(_) => Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
        }
    }

    fn handle_eth_call(&mut self, params: &[JsonVal]) -> Result<String, RpcError> {
        let Some(obj @ JsonVal::Object(_)) = params.first() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        self.validate_call_chain_id(obj)?;
        // #115 simulation visitor (hl-node evm_call.rs): eth_call takes at most
        // request/block/state-overrides/block-overrides; the override arguments
        // are typed, so a malformed one is -32602, not silently dropped.
        if params.len() > 4 {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        }
        if let Some(blk) = params.get(1).filter(|blk| !matches!(blk, JsonVal::Null)) {
            let _ = self.backend.resolve_block_param(blk)?;
        }
        }
        if let Some(state) = params.get(2) {
            validate_state_overrides(state)?;
        }
        if let Some(block) = params.get(3) {
            validate_block_overrides(block)?;
        if self.limiter.try_acquire(LimiterSelector::CallOrEstimateGas) != PermitOutcome::Acquired {
            return Err(RpcError::server("expensive call rate limit exceeded"));
        }
        let outcome = match &self.backend.call_result_override {
            Some(Ok(bytes)) => Ok(json_quote(&encode_0x_bytes(bytes))),
            Some(Err(msg)) => Err(execution_error(msg)),
            None => Ok(r#""0x""#.to_string()),
        };
        self.limiter.release(LimiterSelector::CallOrEstimateGas);
        outcome
    }

    fn handle_eth_estimate_gas(&mut self, params: &[JsonVal]) -> Result<String, RpcError> {
        let Some(obj @ JsonVal::Object(_)) = params.first() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        self.validate_call_chain_id(obj)?;
        // #115 visitor caps eth_estimateGas at request/block/state-override
        // (no block overrides); a malformed state override is -32602.
        if params.len() > 3 {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        }
        if let Some(state) = params.get(2) {
            validate_state_overrides(state)?;
        }
        if self.limiter.try_acquire(LimiterSelector::CallOrEstimateGas) != PermitOutcome::Acquired {
            return Err(RpcError::server("expensive call rate limit exceeded"));
        }
        let outcome = match &self.backend.estimate_gas_override {
            Some(Ok(gas)) => Ok(format!(r#""{gas:#x}""#)),
            Some(Err(msg)) => Err(execution_error(msg)),
            None => {
                let is_create = obj.get_field("to").is_none()
                    || matches!(obj.get_field("to"), Some(JsonVal::Null));
                let base = if is_create { 53_000u64 } else { 21_000u64 };
                let cap = if obj
                    .get_field("from")
                    .and_then(JsonVal::as_str)
                    .and_then(parse_address_str)
                    .is_some_and(|a| self.backend.big_block_users.contains(&a))
                {
                    BIG_BLOCK_GAS_LIMIT
                } else {
                    SMALL_BLOCK_GAS_LIMIT
                };
                Ok(format!(r#""{:#x}""#, base.min(cap)))
            }
        };
        self.limiter.release(LimiterSelector::CallOrEstimateGas);
        outcome
    }

    /// `eth_getLogs` after the #115 poll `0x2a2cb70` (interpreted in
    /// `research/work-items/RE-011-i3922-get-logs-limits`): [`admit_log_filter`], then the range
    /// charge for spans of 10 or more and the filter permit only for spans above 4.
    fn handle_eth_get_logs(&mut self, params: &[JsonVal]) -> Result<String, RpcError> {
        let Some(filter) = params.first() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        let backend = &self.backend;
        let query = admit_log_filter(filter, backend.latest_block_number(), |hash| {
            backend.hash_to_number.get(hash).copied()
        })?;
        let LogAdmission { addresses: addrs, topics: topic_filters, from_block, to_block, .. } = query;
        let (range_charge, permit) = (query.range_charge, query.needs_permit);
        if let Some(units) = range_charge {
            self.backend.log_range_charges.push(units);
            if self.backend.reject_log_range_charges {
                return Err(RpcError::new(RATE_LIMITED_CODE, RATE_LIMITED_MESSAGE));
            }
        }
        if permit && self.limiter.try_acquire(LimiterSelector::FilterLogs) != PermitOutcome::Acquired
        {
            return Err(RpcError::new(RATE_LIMITED_CODE, RATE_LIMITED_MESSAGE));
        }
        let mut out = String::from("[");
        let scanned = scan_logs(&self.backend, filter, &addrs, &topic_filters, from_block, to_block);
        if permit {
            self.limiter.release(LimiterSelector::FilterLogs);
        }
        for (i, log) in scanned?.into_iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push_str(&format_log_json(&log));
        }
        out.push(']');
        Ok(out)
    }

    // #115 admits only zero ommers (0x41d5f1b), serialized before transactions (0x299e332).
    fn format_block_json(&self, b: &RpcBlock, full_txs: bool) -> String {
        let txs_json = if full_txs {
            let mut s = String::from("[");
            for h in &b.tx_hashes {
                if let Some(tx) = self.backend.transactions.get(h) {
                    if s.len() > 1 {
                        s.push(',');
                    }
                    s.push_str(&format_tx_json(tx, Some(b.base_fee_per_gas)));
                }
            }
            s.push(']');
            s
        } else {
            format_hash_array(&b.tx_hashes)
        };
        // #115 0x22dbc3a omits the key only when the option tag is zero.
        let blob_gas = b
            .blob_gas_used
            .map(|used| format!(r#","blobGasUsed":"{used:#x}""#))
            .unwrap_or_default();
        // #115 0x22dbc6d checks a separate option at header +0x20.
        let excess = b
            .excess_blob_gas
            .map(|gas| format!(r#","excessBlobGas":"{gas:#x}""#))
            .unwrap_or_default();
        format!(
            r#"{{"number":"{:#x}","hash":"{}","parentHash":"{}","timestamp":"{:#x}","gasLimit":"{:#x}","gasUsed":"{:#x}","baseFeePerGas":"{:#x}"{blob_gas}{excess},"uncles":[],"transactions":{}}}"#,
            b.number,
            encode_0x_bytes(&b.hash),
            encode_0x_bytes(&b.parent_hash),
            b.timestamp,
            b.gas_limit,
            b.gas_used,
            b.base_fee_per_gas,
            txs_json
        )
    }
}

// 0x640b638 resolves to 0x16f0fb0, distinct from the item visitor.
const EXPECTED_FORWARD_BYTES: &str =
    "a variable number of bytes represented as a hex string, an array of u8, or raw bytes";

// -0, fractional syntax and overflow take different parser paths.
fn forward_integer(n: &str) -> bool {
    n.parse::<u64>().is_ok() || n.parse::<i64>().is_ok_and(|v| v < 0)
}

// The named visitor (0x1707920) skips unrelated keys and rejects a second
// "bytes". Both forms enter 0x1702c60 and pass even empty buffers to the poll.
enum ForwardBytesError<'a> {
    Hex(&'a str),
    Item(usize, String),
    Argument(String),
    Other,
}

fn forward_bytes(value: &JsonVal) -> Result<Vec<u8>, ForwardBytesError<'_>> {
    match value {
        JsonVal::Str(text) => {
            decode_raw_tx_hex(text.as_bytes()).map_err(|_| ForwardBytesError::Hex(text))
        }
        // 0x1705877..0x17058a5 accepts integer tags only, unsigned payload < 256.
        JsonVal::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let kind = match item {
                    JsonVal::Number(n) => {
                        if let Ok(byte) = n.parse::<u8>() {
                            return Ok(byte);
                        }
                        if forward_integer(n) {
                            return Err(ForwardBytesError::Item(
                                index,
                                format!("invalid value: integer `{n}`, expected u8"),
                            ));
                        }
                        return Err(ForwardBytesError::Other);
                    }
                    JsonVal::Null => "null".to_owned(),
                    JsonVal::Bool(b) => format!("boolean `{b}`"),
                    JsonVal::Str(s) => format!("string {s:?}"),
                    JsonVal::Array(_) => "sequence".to_owned(),
                    JsonVal::Object(_) => "map".to_owned(),
                };
                Err(ForwardBytesError::Item(
                    index,
                    format!("invalid type: {kind}, expected u8"),
                ))
            })
            .collect(),
        JsonVal::Number(n) if forward_integer(n) => {
            Err(ForwardBytesError::Argument(format!("integer `{n}`")))
        }
        JsonVal::Number(_) => Err(ForwardBytesError::Other),
        JsonVal::Null => Err(ForwardBytesError::Argument("null".to_owned())),
        JsonVal::Bool(b) => Err(ForwardBytesError::Argument(format!("boolean `{b}`"))),
        JsonVal::Object(_) => Err(ForwardBytesError::Argument("map".to_owned())),
    }
}

/// Named `eth_call`/`eth_estimateGas` arguments in positional order, mirroring
/// the #115 visitor: `request` is required, `block_id`/`blockId` optional,
/// `eth_call` takes `state_overrides`/`block_overrides` (camelCase aliases
/// included) while `eth_estimateGas` takes the singular `state_override`.
/// A repeated field (either spelling) or a missing `request` is invalid;
/// unknown fields are ignored, as the native visitor ignores them.
fn named_sim_params(method: &str, fields: &[(String, JsonVal)]) -> Option<Vec<JsonVal>> {
    let mut slots: [Option<&JsonVal>; 4] = [None; 4];
    for (name, value) in fields {
        let index = match name.as_str() {
            "request" => 0,
            "block_id" | "blockId" => 1,
            "state_overrides" | "stateOverrides" if method == "eth_call" => 2,
            "state_override" | "stateOverride" if method == "eth_estimateGas" => 2,
            "block_overrides" | "blockOverrides" if method == "eth_call" => 3,
            _ => continue,
        };
        if slots[index].replace(value).is_some() {
            return None;
        }
    }
    let request = slots[0]?;
    let mut out = vec![request.clone()];
    for slot in &slots[1..] {
        out.push(slot.map_or(JsonVal::Null, |value| (*value).clone()));
    }
    while matches!(out.last(), Some(JsonVal::Null)) && out.len() > 1 {
        out.pop();
    }
    Some(out)
}

/// JSON-RPC error for a failed `eth_call`/`eth_estimateGas` execution.
///
/// A revert is not a server fault: Ethereum clients (geth/reth, EIP-1474
/// execution errors) report it as code `3`, message `execution reverted`
/// (plus `: <reason>` for a Solidity `Error(string)`), and the raw revert
/// bytes in `data` so ethers/viem can decode the reason or custom error.
/// The backend reports execution failures as text, so a revert arrives as
/// `execution reverted`, `execution reverted: <reason>`, or
/// `execution reverted: 0x<revert bytes>`; re-encode a text reason as
/// `Error(string)` (`0x08c379a0` ++ ABI string) and pass raw bytes through.
/// Any other execution failure (out of gas, insufficient funds, ...) keeps
/// the generic `-32000` server-error shape.
fn execution_error(msg: &str) -> RpcError {
    const REVERTED: &str = "execution reverted";
    let Some(rest) = msg.strip_prefix(REVERTED) else {
        return RpcError::server(msg.to_string());
    };
    let Some(reason) = rest.strip_prefix(": ").filter(|r| !r.is_empty()) else {
        return if rest.is_empty() {
            RpcError::with_data(3, REVERTED, json_quote("0x"))
        } else {
            RpcError::server(msg.to_string())
        };
    };
    if let Some(hex) = reason.strip_prefix("0x") {
        if hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return RpcError::with_data(3, REVERTED, json_quote(reason));
        }
    }
    let mut data = Vec::with_capacity(4 + 64 + reason.len().div_ceil(32) * 32);
    data.extend_from_slice(&[0x08, 0xc3, 0x79, 0xa0]);
    data.extend_from_slice(&[0u8; 31]);
    data.push(0x20);
    let mut len_word = [0u8; 32];
    len_word[24..].copy_from_slice(&(reason.len() as u64).to_be_bytes());
    data.extend_from_slice(&len_word);
    data.extend_from_slice(reason.as_bytes());
    data.resize(4 + 64 + reason.len().div_ceil(32) * 32, 0);
    RpcError::with_data(3, msg.to_string(), json_quote(&encode_0x_bytes(&data)))
}

fn error_envelope(id_json: &str, code: i32, message: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id_json},"error":{{"code":{code},"message":{}}}}}"#,
        json_quote(message)
    )
}

// #115 positional count visitor 0x29ffb40 uses 0x29fe020 for strings.
// An empty magnitude is zero. Only the decoded value is capped to five.
fn fee_history_count(value: &JsonVal) -> Option<u64> {
    let text = match value {
        JsonVal::Number(n) => return n.parse().ok(),
        JsonVal::Str(s) => s.as_bytes(),
        _ => return None,
    };
    let (digits, radix) = match text {
        [b'0', b'x' | b'X', rest @ ..] => (rest, 16),
        [b'0', b'o' | b'O', rest @ ..] => (rest, 8),
        [b'0', b'b' | b'B', rest @ ..] => (rest, 2),
        _ => (text, 10),
    };
    let mut count = 0u64;
    for &byte in digits {
        if byte == b'_' {
            continue;
        }
        let digit = char::from(byte).to_digit(radix)?;
        count = count
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(digit))?;
    }
    Some(count)
}

/// JSON-RPC error of a fee-history rule. #115 maps tags 0x17 and 9 to code -32602 with these
/// messages (`RE-011-node115-fee-history-request-admission`); other variants keep their name.
fn fee_history_error(error: FeeHistoryError) -> RpcError {
    match error {
        FeeHistoryError::InvalidRewardPercentiles => {
            RpcError::invalid_params("invalid reward percentiles")
        }
        FeeHistoryError::InvalidBlockRange => RpcError::invalid_params("invalid block range"),
        other => RpcError::invalid_params(format!("{other:?}")),
    }
}

// #115 0x232dff0 stages fresh metadata for each system row before serialization.
/// Reward percentiles of one stored block (reward window `0x2a20d80..0x2a210d0`).
///
/// The in-memory record keeps one price per transaction. It is supplied as the zero-prefix
/// cap, so the reward is `gas_price - base_fee` (saturating). That equals the native
/// effective tip when the stored price is the effective gas price (assumption). Receipts
/// supply cumulative gas in block order; a decrease panics natively and is an internal error here.
fn fee_history_rewards(
    backend: &InMemoryEvmRpcBackend,
    block: &RpcBlock,
    percentiles: &[f64],
) -> Result<Vec<u128>, RpcError> {
    let tx: Vec<RewardTxFields> = block
        .tx_hashes
        .iter()
        .filter_map(|hash| backend.transactions.get(hash))
        .map(|tx| RewardTxFields {
            zero_cap: tx.gas_price,
            ..RewardTxFields::default()
        })
        .collect();
    let cumulative: Vec<u64> = block
        .tx_hashes
        .iter()
        .filter_map(|hash| backend.receipts.get(hash))
        .map(|receipt| receipt.cumulative_gas_used)
        .collect();
    block_reward_percentiles(&tx, &cumulative, block.base_fee_per_gas, percentiles)
        .map_err(|_| RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR))
}

fn format_system_transactions(block: &RpcBlock) -> String {
    let mut out = String::from("[");
    for (index, tx) in block.system_transactions.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        out.push_str(&format_tx_at(tx, &block.hash, block.number, index as u64, None));
    }
    out.push(']');
    out
}

/// Stored transaction projection shared with the node's archive replies.
/// Ordinary hits carry the header base fee. System rows omit it at 0x232e462.
pub fn format_tx_json(tx: &RpcTransaction, base_fee: Option<u64>) -> String {
    format_tx_at(tx, &tx.block_hash, tx.block_number, tx.tx_index, base_fee)
}

fn format_tx_at(
    tx: &RpcTransaction,
    hash: &[u8; 32],
    number: u64,
    index: u64,
    base_fee: Option<u64>,
) -> String {
    let to_json = match tx.to {
        Some(addr) => json_quote(&encode_0x_bytes(&addr)),
        None => "null".to_string(),
    };
    // #115 0x2961ff4 / 0x298a1bd write gasPrice inside the legacy fee group.
    // 0x29898ed, 0x2989d35 and 0x2989680 write two independent u128 caps.
    // The outer writer at 0x22e06e4 emits the constructor price for these rows.
    let mut out = String::with_capacity(416);
    let _ = write!(out, r#"{{"nonce":"{:#x}","#, tx.nonce);
    let _ = match tx.dynamic_fee {
        None => write!(out, r#""gasPrice":"{:#x}","gas":"{:#x}""#, tx.gas_price, tx.gas),
        Some(fee) => write!(
            out,
            r#""gas":"{:#x}","maxFeePerGas":"{:#x}","maxPriorityFeePerGas":"{:#x}""#,
            tx.gas, fee.max_fee_per_gas, fee.max_priority_fee_per_gas,
        ),
    };
    let _ = write!(
        out,
        r#","to":{},"value":"{:#x}","input":"{}","hash":"{}","blockHash":"{}","blockNumber":"{:#x}","transactionIndex":"{:#x}","from":"{}""#,
        to_json,
        tx.value,
        encode_0x_bytes(&tx.input),
        encode_0x_bytes(&tx.hash),
        encode_0x_bytes(hash),
        number,
        index,
        encode_0x_bytes(&tx.from),
    );
    if let Some(fee) = tx.dynamic_fee {
        // Constructor 0x16ef450, including the base-above-cap arm at
        // 0x16ef50e. The receipt builder returns the cap on that arm.
        let price = match base_fee {
            None => fee.max_fee_per_gas,
            Some(base) => {
                let base = u128::from(base);
                let room = fee.max_fee_per_gas.saturating_sub(base);
                base + room.min(fee.max_priority_fee_per_gas)
            }
        };
        let _ = write!(out, r#","gasPrice":"{price:#x}""#);
    }
    out.push('}');
    out
}

/// One `Log` as the #115 writer `0x299e070` emits it (RE-011-i3922-log-json): keys `address`,
/// `topics`, `data`, `blockHash`, `blockNumber`, `blockTimestamp` (only when present, the
/// `cmpq $0, 0x10(%rbx)` at `0x299e153`), `transactionHash` (`null` when absent),
/// `transactionIndex`, `logIndex`, `removed`; quantities are minimal lowercase hex, hashes,
/// addresses and data lowercase `0x` hex. `Vec<Log>` (`0x25bd2a0`) joins them with `,` inside
/// `[` `]`; receipts reach the same writer through the `logs` entry (`0x262d5c0`).
pub fn format_log_json(log: &RpcLog) -> String {
    let timestamp = log
        .block_timestamp
        .map(|t| format!(r#","blockTimestamp":"{t:#x}""#))
        .unwrap_or_default();
    let tx_hash = log
        .tx_hash
        .map(|h| json_quote(&encode_0x_bytes(&h)))
        .unwrap_or_else(|| "null".to_owned());
    format!(
        r#"{{"address":"{}","topics":{},"data":"{}","blockHash":"{}","blockNumber":"{:#x}"{timestamp},"transactionHash":{tx_hash},"transactionIndex":"{:#x}","logIndex":"{:#x}","removed":{}}}"#,
        encode_0x_bytes(&log.address),
        format_hash_array(&log.topics),
        encode_0x_bytes(&log.data),
        encode_0x_bytes(&log.block_hash),
        log.block_number,
        log.tx_index,
        log.log_index,
        log.removed,
    )
}

/// The #115 receipt assembler `0x171f7e0` (inlined `z_forks/reth-rpc-eth-types/src/utils.rs`,
/// RE-011-i3922-receipt-logs): walks the first `index` receipt rows of the block, given as
/// `(cumulative_gas_used, log_count)`, and returns the last visited row's cumulative gas and
/// the sum of their log counts. Index 0 or no rows gives `(0, 0)`; an index past the rows
/// stops at the last row. The sum is a checked add (`add`/`jb` at `0x171f960`); `None` is the
/// overflow that panics at `utils.rs:19:13` in #115.
pub fn receipt_prefix(index: u64, rows: &[(u64, u64)]) -> Option<(u64, u64)> {
    let take = usize::try_from(index).unwrap_or(usize::MAX);
    let mut prior_cumulative = 0u64;
    let mut first_log_index = 0u64;
    for &(cumulative, log_count) in rows.iter().take(take) {
        prior_cumulative = cumulative;
        first_log_index = first_log_index.checked_add(log_count)?;
    }
    Some((prior_cumulative, first_log_index))
}

/// Receipt `effectiveGasPrice` of a dynamic-fee transaction as the #115 builder `0x16c1830`
/// computes it in its arms `0x16c30e4` (tag 2), `0x16c314c` (tag 3) and `0x16c3079` (tag 4)
/// (RE-011-i3922-receipt-effective-price): without a base fee the max fee; otherwise, with the
/// headroom `max_fee - base_fee` clamped at 0 (`sub`/`sbb`, two `cmovb`), the max fee when the
/// priority fee is at least the headroom (`jae`), else priority fee + base fee. That sum is
/// below the max fee, so the carry panic of `alloy-eips/src/eip1559/helpers.rs:24:13` cannot fire.
pub fn receipt_effective_gas_price(max_fee: u128, priority_fee: u128, base_fee: Option<u64>) -> u128 {
    let Some(base_fee) = base_fee.map(u128::from) else {
        return max_fee;
    };
    if priority_fee >= max_fee.saturating_sub(base_fee) {
        max_fee
    } else {
        priority_fee + base_fee
    }
}

/// `effectiveGasPrice` of a stored transaction's receipt: the legacy / EIP-2930 gas price (arms
/// `0x16c306f` and `0x16c31b1` copy it), or [`receipt_effective_gas_price`] over the dynamic
/// fee caps and the block base fee. The #115 callers take that base fee from the block record
/// (`eth_getTransactionReceipt` `0x2a275cb`, `eth_getBlockReceipts` `0x294d15b`).
pub fn receipt_price(tx: &RpcTransaction, base_fee: Option<u64>) -> u128 {
    match tx.dynamic_fee {
        None => tx.gas_price,
        Some(fee) => receipt_effective_gas_price(fee.max_fee_per_gas, fee.max_priority_fee_per_gas, base_fee),
    }
}

/// Receipt `blobGasUsed` of an EIP-4844 transaction with `blob_count` versioned hashes, as the
/// #115 builder `0x16c1830` computes it (RE-011-i3922-receipt-logs): the count at transaction
/// `+0xc0` (`0x16c1959`) times `DATA_GAS_PER_BLOB = 0x20000` (`shl $0x11` at `0x16c196d`).
/// `None` is a count of `2^47` or more (`shr $0x2f`/`jne` at `0x16c1963`), which panics with
/// the multiply overflow at `z_vendor/alloy-consensus/src/transaction/mod.rs:215:39` in #115.
pub fn receipt_blob_gas_used(blob_count: u64) -> Option<u64> {
    (blob_count >> 47 == 0).then_some(blob_count << 17)
}

/// The #115 receipt log map `0x17177d0` (called from the builder `0x16c1830` at `0x16c2ea9`,
/// RE-011-i3922-receipt-logs): every log of a receipt reply gets `blockHash`, `blockNumber`,
/// `blockTimestamp` (always present: tag 1 at `0x1717996`), `transactionHash` and
/// `transactionIndex` from the transaction's block metadata, `removed: false` (`0x1717a43`)
/// and consecutive `logIndex` values from `first_log_index`, incremented with saturation at
/// `u64::MAX` (`inc`/`cmove` at `0x1717945`).
pub fn receipt_rpc_logs(r: &RpcReceipt, block_timestamp: u64, first_log_index: u64) -> Vec<RpcLog> {
    let mut next = first_log_index;
    r.logs
        .iter()
        .map(|log| {
            let log_index = next;
            next = next.saturating_add(1);
            RpcLog {
                block_number: r.block_number,
                block_hash: r.block_hash,
                tx_hash: Some(r.tx_hash),
                tx_index: r.tx_index,
                log_index,
                block_timestamp: Some(block_timestamp),
                removed: false,
                ..log.clone()
            }
        })
        .collect()
}

impl InMemoryEvmRpcBackend {
    /// One `eth_getTransactionReceipt` / `eth_getBlockReceipts` element as #115 assembles it
    /// (RE-011-i3922-receipt-logs): the block is read by the transaction's height, and a height
    /// without a readable block replies [`invalid_block_height`] (RE-011-i3922-receipt-block-read);
    /// `gasUsed` is the cumulative gas minus the prior row's, clamped at zero (`sub`/`cmovae` at
    /// `0x171f9b2`), and the logs come from [`receipt_rpc_logs`] with the block timestamp and the
    /// first log index of [`receipt_prefix`].
    /// `from`, `to` and `contractAddress` come from the stored transaction, `blobGasUsed` from its
    /// blob count ([`receipt_blob_gas_used`]; #115 reads no stored value, RE-011-i3922-receipt-blob-gas)
    /// and `effectiveGasPrice` from [`receipt_price`] with the block's base fee; without the transaction the receipt is
    /// absent (`None`), as #115 assembles a receipt only from its transaction (assumption for this
    /// store: the archive keeps both). Assumptions: the log-count overflow (a panic in #115)
    /// replies `Internal error`, and so does a blob count of `2^47` or more (the multiply
    /// overflow panic at `0x16c1963`); the block read comes first, as in #115.
    pub fn receipt_reply(&self, r: &RpcReceipt) -> Result<Option<String>, RpcError> {
        let Some(tx) = self.transactions.get(&r.tx_hash) else {
            return Ok(None);
        };
        let Some(block) = self.blocks_by_number.get(&r.block_number) else {
            return Err(invalid_block_height(r.block_number));
        };
        let blob_used = match tx.blob_count {
            None => None,
            Some(count) => Some(
                receipt_blob_gas_used(count)
                    .ok_or_else(|| RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR))?,
            ),
        };
        let rows: Vec<(u64, u64)> = block
            .tx_hashes
            .iter()
            .map_while(|h| self.receipts.get(h))
            .map(|row| (row.cumulative_gas_used, row.logs.len() as u64))
            .collect();
        let (prior_cumulative, first_log_index) = receipt_prefix(r.tx_index, &rows)
            .ok_or_else(|| RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR))?;
        let logs = receipt_rpc_logs(r, block.timestamp, first_log_index);
        let gas_used = r.cumulative_gas_used.saturating_sub(prior_cumulative);
        let price = receipt_price(tx, Some(block.base_fee_per_gas));
        Ok(Some(format_receipt_json(r, &logs, gas_used, price, blob_used, tx)))
    }
}

/// The error of a #115 receipt read whose block cannot be read at `height`
/// (RE-011-i3922-receipt-block-read). The block reader `0x2698f40` folds a missing key, a read
/// error and a decoder rejection into `None` (tag 2); the blocking task `0x2b2be60` turns `None`
/// into reader error 0 with the height (`0x2b2c08b`), `eth_getTransactionReceipt` (`0x2a26d40`)
/// wraps it as store error `0x27` (`0x2a273aa`) and the converter `0x1705060` writes -32603 with
/// the reader error's Display (`0x16940b0`: `invalid block height: {}`).
pub fn invalid_block_height(height: u64) -> RpcError {
    RpcError::new(JSONRPC_INTERNAL_ERROR, format!("invalid block height: {height}"))
}

/// The 2048-bit logs bloom the #115 builder accrues over a receipt's logs (`0x16c2f64`, the
/// accrual `0x144f630` per log: the address, then each topic): three 11-bit indexes from the
/// first six bytes of each keccak-256, bit `i` set in byte `255 - i / 8` (RE-011-i3922-receipt-logs).
pub fn logs_bloom(logs: &[RpcLog]) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    for log in logs {
        for item in std::iter::once(&log.address[..]).chain(log.topics.iter().map(|t| &t[..])) {
            let hash = keccak256(item);
            for i in [0, 2, 4] {
                let bit = (usize::from(hash[i]) << 8 | usize::from(hash[i + 1])) & 0x7ff;
                bloom[255 - bit / 8] |= 1 << (bit % 8);
            }
        }
    }
    bloom
}

/// `contractAddress` of a creation (`to` absent): the last 20 bytes of keccak-256 over the RLP
/// list `[sender, nonce]`, which the #115 builder encodes at `0x16c2b78..0x16c2d3b`.
pub fn create_address(sender: &[u8; 20], nonce: u64) -> [u8; 20] {
    let be = nonce.to_be_bytes();
    let digits = &be[be.iter().take_while(|b| **b == 0).count()..];
    let mut nonce_rlp = Vec::with_capacity(9);
    match digits {
        [] => nonce_rlp.push(0x80),
        [b] if *b < 0x80 => nonce_rlp.push(*b),
        _ => {
            nonce_rlp.push(0x80 + digits.len() as u8);
            nonce_rlp.extend_from_slice(digits);
        }
    }
    let mut item = vec![0xc0 + (21 + nonce_rlp.len()) as u8, 0x94];
    item.extend_from_slice(sender);
    item.extend_from_slice(&nonce_rlp);
    keccak256(&item)[12..].try_into().expect("20 bytes")
}

/// One receipt as the #115 writer `0x299db20` emits it for the transaction types interpreted in
/// RE-011-i3922-receipt-logs: `type` first, the inner receipt (`0x298a370`: `status`,
/// `cumulativeGasUsed`, `logs`, `logsBloom`), then `transactionHash`, `transactionIndex`,
/// `blockHash`, `blockNumber`, `gasUsed`, `effectiveGasPrice`, `blobGasUsed` when present
/// (`0x299ddf7`), `blobGasPrice` when present (`0x299de29`), `from`, `to` (`null` for a
/// creation) and `contractAddress` (`null` unless a creation).
/// `effectiveGasPrice` is the u128 the builder stores at output `+0x1c0` ([`receipt_price`]);
/// `blob_gas_used` is the builder's derived `Option` (`0x16c1a02`), written when `Some`.
fn format_receipt_json(
    r: &RpcReceipt,
    logs: &[RpcLog],
    gas_used: u64,
    price: u128,
    blob_gas_used: Option<u64>,
    tx: &RpcTransaction,
) -> String {
    let mut logs_json = String::from("[");
    for (i, log) in logs.iter().enumerate() {
        if i != 0 {
            logs_json.push(',');
        }
        logs_json.push_str(&format_log_json(log));
    }
    logs_json.push(']');
    // #115 0x299ddf7 and 0x299de29 skip these keys for None. The price payload is 128 bits.
    let blob_used = blob_gas_used
        .map(|used| format!(r#","blobGasUsed":"{used:#x}""#))
        .unwrap_or_default();
    let blob_price = r
        .blob_gas_price
        .map(|price| format!(r#","blobGasPrice":"{price:#x}""#))
        .unwrap_or_default();
    let bloom = logs_bloom(logs);
    let to = match tx.to {
        Some(a) => json_quote(&encode_0x_bytes(&a)),
        None => "null".to_owned(),
    };
    let contract = match tx.to {
        None => json_quote(&encode_0x_bytes(&create_address(&tx.from, tx.nonce))),
        Some(_) => "null".to_owned(),
    };
    // #115 0x299dcf7 serializes the inner receipt before transaction metadata.
    format!(
        r#"{{"type":"{:#x}","status":"{:#x}","cumulativeGasUsed":"{:#x}","logs":{},"logsBloom":"{}","transactionHash":"{}","transactionIndex":"{:#x}","blockHash":"{}","blockNumber":"{:#x}","gasUsed":"{:#x}","effectiveGasPrice":"{:#x}"{blob_used}{blob_price},"from":"{}","to":{to},"contractAddress":{contract}}}"#,
        r.tx_type,
        r.status,
        r.cumulative_gas_used,
        logs_json,
        encode_0x_bytes(&bloom),
        encode_0x_bytes(&r.tx_hash),
        r.tx_index,
        encode_0x_bytes(&r.block_hash),
        r.block_number,
        gas_used,
        price,
        encode_0x_bytes(&tx.from),
    )
}

fn format_hash_array(hashes: &[[u8; 32]]) -> String {
    let mut out = String::from("[");
    for (i, h) in hashes.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(&json_quote(&encode_0x_bytes(h)));
    }
    out.push(']');
    out
}

/// The #115 log scan (`0x2a2cb70` from `0x2a2d637`, RE-011-i3922-get-logs-scan): blocks are
/// read in inclusive chunks of `LOG_SCAN_CHUNK` from `from_block` (`step_by(5)` at
/// `0x2a2d743`, end `start + 4` at `0x2a2dbb5`) and a chunk with a missing block fails as
/// `invalid block range` (the archive read `0x2a0acc0` compares the row count). Per block the
/// collector `0x16bffa0` skips a block whose hash differs from a `blockHash` filter and every
/// block when `toBlock` is `earliest`; logs keep block, receipt and log order. The
/// response budget (`LOG_RESPONSE_BUDGET`, `0x2a2d67e`) is charged per matching log.
/// Not modelled: the header bloom prefilter (the in-memory store has no blooms; it only
/// skips blocks whose bloom is inconsistent with their logs) and the permit's time budget.
fn scan_logs(
    backend: &InMemoryEvmRpcBackend,
    filter: &JsonVal,
    addresses: &BTreeSet<[u8; 20]>,
    topics: &[BTreeSet<[u8; 32]>; 4],
    from_block: u64,
    to_block: u64,
) -> Result<Vec<RpcLog>, RpcError> {
    let (block_hash, to_earliest) = match log_filter_bounds(filter)? {
        LogBounds::Hash(hash) => (Some(hash), false),
        LogBounds::Range(_, to) => (None, matches!(to, Some(NumberSelector { raw_mode: 3, .. }))),
    };
    let mut in_range: Vec<&RpcLog> = backend
        .logs
        .iter()
        .filter(|log| (from_block..=to_block).contains(&log.block_number))
        .collect();
    in_range.sort_by_key(|log| (log.block_number, log.log_index));
    let mut pending = in_range.into_iter().peekable();
    let mut budget = LOG_RESPONSE_BUDGET;
    let mut out = Vec::new();
    for number in from_block..=to_block {
        if (number - from_block) % LOG_SCAN_CHUNK == 0 {
            let end = number.saturating_add(LOG_SCAN_CHUNK - 1).min(to_block);
            let stored = backend.blocks_by_number.range(number..=end).count() as u64;
            if stored != end - number + 1 {
                // 0x2a0b0ec: a short archive read returns tag 9, converted like a reversed range.
                return Err(invalid_block_range());
            }
        }
        let header = &backend.blocks_by_number[&number];
        let header_hash = header.hash;
        let skip = to_earliest || block_hash.is_some_and(|hash| hash != header_hash);
        while let Some(log) = pending.next_if(|log| log.block_number == number) {
            if skip || !log_matches(addresses, topics, &log.address, &log.topics) {
                continue;
            }
            let cost = log_response_cost(log.topics.len(), log.data.len());
            budget = budget.checked_sub(cost).ok_or_else(|| {
                RpcError::with_data(
                    OVERSIZED_RESPONSE_CODE,
                    OVERSIZED_RESPONSE_MESSAGE,
                    format!("\"Exceeded max limit of {LOG_RESPONSE_BUDGET}\""),
                )
            })?;
            // 0x16bffa0 copies the header timestamp (row +0x238) into every log and passes
            // `removed = false`.
            out.push(RpcLog { block_timestamp: Some(header.timestamp), removed: false, ..log.clone() });
        }
    }
    Ok(out)
}

fn invalid_block_range() -> RpcError {
    RpcError::invalid_params("invalid block range")
}

/// Response-size budget of one `eth_getLogs` request (`movq $0x100000, 0x5c8(%r12)` at
/// `0x2a2d67e`), shared by every block of the scan.
pub const LOG_RESPONSE_BUDGET: u64 = 0x10_0000;
/// Blocks per archive read of the log scan (`step_by(5)`, chunk end `start + 4`).
pub const LOG_SCAN_CHUNK: u64 = 5;
/// jsonrpsee's oversized-response code and message, built by `0x17024e0` from `0x16c048f`
/// (`-32008`) and `.rodata` `0x47c3cd`; the data member is `"Exceeded max limit of 1048576"`.
pub const OVERSIZED_RESPONSE_CODE: i32 = -32008;
pub const OVERSIZED_RESPONSE_MESSAGE: &str = "Response is too big";

/// Budget charged for one matching log by the #115 collector `0x16bffa0`: 256 bytes plus two per
/// data byte plus 66 per topic, each step saturating.
pub fn log_response_cost(topics: usize, data_len: usize) -> u64 {
    (data_len as u64)
        .saturating_mul(2)
        .saturating_add(256)
        .saturating_add((topics as u64).saturating_mul(66))
}

/// The #115 log predicate (`0x1450ad0`): an empty set matches anything; a non-empty position
/// needs a topic at that position; a log with more than four topics never matches.
pub fn log_matches(
    addresses: &BTreeSet<[u8; 20]>,
    topics: &[BTreeSet<[u8; 32]>; 4],
    address: &[u8; 20],
    log_topics: &[[u8; 32]],
) -> bool {
    if !addresses.is_empty() && !addresses.contains(address) {
        return false;
    }
    log_topics.len() <= 4
        && topics.iter().enumerate().all(|(position, allowed)| match log_topics.get(position) {
            Some(topic) => allowed.is_empty() || allowed.contains(topic),
            None => allowed.is_empty(),
        })
}

/// Admitted `eth_getLogs` query: distinct addresses and topics, resolved bounds, the units the
/// poll charges to the client's range limiter and whether it takes the filter permit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogAdmission {
    pub addresses: BTreeSet<[u8; 20]>,
    pub topics: [BTreeSet<[u8; 32]>; 4],
    pub from_block: u64,
    pub to_block: u64,
    pub range_charge: Option<u64>,
    pub needs_permit: bool,
}

/// The #115 `eth_getLogs` admission (`0x2a2cb70` up to the charge `0x2502740` and permit
/// `0x2a04070`): the block option is decoded with the filter, the five set limits are checked,
/// `fromBlock` is resolved before `toBlock` (resolver `0x232df90`: absent, latest, finalized and
/// safe give `head`, earliest 0, a number itself, pending no block), then the reversed-range and
/// span checks. `block_by_hash` is the hash index.
pub fn admit_log_filter(
    filter: &JsonVal,
    head: u64,
    block_by_hash: impl Fn(&[u8; 32]) -> Option<u64>,
) -> Result<LogAdmission, RpcError> {
    let JsonVal::Object(_) = filter else {
        return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
    };
    // Each position is a hash set in #115, so the limits count distinct values.
    let mut addrs: BTreeSet<[u8; 20]> = BTreeSet::new();
    if let Some(addr_v) = filter.get_field("address") {
        match addr_v {
            JsonVal::Str(s) => {
                addrs.insert(
                    parse_address_str(s)
                        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
                );
            }
            JsonVal::Array(arr) => {
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                    addrs.insert(
                        parse_address_str(s)
                            .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
                    );
                }
            }
            JsonVal::Null => {}
            _ => return Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
        }
    }
    let mut topic_filters: [BTreeSet<[u8; 32]>; 4] = Default::default();
    if let Some(topics_v) = filter.get_field("topics") {
        let Some(arr) = topics_v.as_array() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        if arr.len() > 4 {
            return Err(RpcError::invalid_params("too many topic positions"));
        }
        for (pos, entry) in arr.iter().enumerate() {
            match entry {
                JsonVal::Null => {}
                JsonVal::Str(s) => {
                    let h = parse_hash32_str(s)
                        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                    topic_filters[pos].insert(h);
                }
                JsonVal::Array(sub) => {
                    for item in sub {
                        let s = item
                            .as_str()
                            .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                        let h = parse_hash32_str(s)
                            .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                        topic_filters[pos].insert(h);
                    }
                }
                _ => return Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
            }
        }
    }
    // The block option is decoded with the filter, before any limit is checked.
    let bounds = log_filter_bounds(filter)?;
    let topic_counts = topic_filters.each_ref().map(BTreeSet::len);
    if !validate_log_filter_limits(addrs.len(), topic_counts) {
        return Err(RpcError::invalid_params(format!(
            "{LOG_FILTER_LIMIT_ERROR} {MAX_FILTER_ITEMS}"
        )));
    }

    let (from_block, to_block) = match bounds {
        LogBounds::Hash(hash) => {
            let number = block_by_hash(&hash).ok_or_else(|| {
                block_not_found(&format!("hash {}", encode_0x_bytes(&hash)))
            })?;
            (number, number)
        }
        LogBounds::Range(from, to) => {
            let from = log_bound(from, head)?;
            (from, log_bound(to, head)?)
        }
    };
    let Some(span) = to_block.checked_sub(from_block) else {
        return Err(RpcError::invalid_params("invalid block range"));
    };
    if span > MAX_LOG_BLOCK_RANGE {
        return Err(RpcError::invalid_params(format!(
            "{LOG_BLOCK_RANGE_ERROR} {MAX_LOG_BLOCK_RANGE}"
        )));
    }
    Ok(LogAdmission {
        addresses: addrs,
        topics: topic_filters,
        from_block,
        to_block,
        range_charge: log_range_charge(span),
        needs_permit: log_scan_needs_permit(span),
    })
}

/// Resolver `0x232df90` for one `eth_getLogs` bound.
fn log_bound(bound: Option<NumberSelector>, head: u64) -> Result<u64, RpcError> {
    match bound {
        None => Ok(head),
        Some(sel) if sel.raw_mode == 4 => Err(block_not_found("pending")),
        Some(NumberSelector { raw_mode: 3, .. }) => Ok(0),
        Some(NumberSelector { raw_mode: 5, number }) => Ok(number.unwrap_or(0)),
        Some(_) => Ok(head),
    }
}

/// Block option of an `eth_getLogs` filter: a hash, or a `fromBlock`/`toBlock` pair where `None`
/// is an absent bound.
enum LogBounds {
    Hash([u8; 32]),
    Range(Option<NumberSelector>, Option<NumberSelector>),
}

fn log_filter_bounds(filter: &JsonVal) -> Result<LogBounds, RpcError> {
    let bound = |key| match filter.get_field(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(text)) => parse_number_text(text)
            .map(Some)
            .map_err(|_| RpcError::invalid_params(MSG_INVALID_PARAMS)),
        Some(_) => Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
    };
    let (from, to) = (bound("fromBlock")?, bound("toBlock")?);
    match filter.get_field("blockHash") {
        None | Some(JsonVal::Null) => Ok(LogBounds::Range(from, to)),
        // `.rodata` 0x5f3e66: a hash with either bound is a decode error (reply text not interpreted).
        Some(_) if from.is_some() || to.is_some() => {
            Err(RpcError::invalid_params(MSG_INVALID_PARAMS))
        }
        Some(JsonVal::Str(text)) => parse_hash32_str(text)
            .map(LogBounds::Hash)
            .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS)),
        Some(_) => Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
    }
}

/// EthApiError `HeaderNotFound` as converted by `0x5bdbf30`: -32001, `block not found: {id}`.
fn block_not_found(id: &str) -> RpcError {
    RpcError::new(BLOCK_NOT_FOUND_CODE, format!("block not found: {id}"))
}

fn encode_0x_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let rest = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if rest.is_empty() || rest.len() > 16 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(rest, 16).ok()
}

}

fn invalid_params() -> RpcError {
    RpcError::invalid_params(MSG_INVALID_PARAMS)
}

/// Quantity as hl-node `block_overrides::Quantity`: unsigned JSON integer, or
/// text in the `storage_slot_text` grammar (64-char padding rule included).
fn override_quantity(val: &JsonVal) -> Result<[u8; 32], RpcError> {
    match val {
        JsonVal::Number(text) => {
            let number = json_unsigned_integer(text).ok_or_else(invalid_params)?;
            let mut word = [0; 32];
            word[24..].copy_from_slice(&number.to_be_bytes());
            Ok(word)
        }
        JsonVal::Str(text) => {
            let padded = match (text.len(), text.get(..2)) {
                (64, Some(radix @ ("0b" | "0B"))) => format!("{radix}0{}", &text[2..]),
                (64, Some("0x" | "0X" | "0o" | "0O")) => text.clone(),
                (64, _) => format!("0{text}"),
                _ => text.clone(),
            };
            storage_slot_text::decode_storage_slot_text(&padded).map_err(|_| invalid_params())
        }
        _ => Err(invalid_params()),
    }
}

fn override_quantity64(val: &JsonVal) -> Result<(), RpcError> {
    let word = override_quantity(val)?;
    if word[..24].iter().any(|b| *b != 0) {
        return Err(invalid_params());
    }
    Ok(())
}

/// Fixed-size bytes as hl-node `Fixed<N>`: exact-length hex text (optional
/// `0x`) or a JSON byte array.
fn override_fixed(val: &JsonVal, len: usize) -> Result<(), RpcError> {
    match val {
        JsonVal::Str(text) => {
            let digits = text.strip_prefix("0x").unwrap_or(text);
            if digits.len() != 2 * len || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid_params());
            }
            Ok(())
        }
        JsonVal::Array(items) => {
            if items.len() != len || items.iter().any(|item| hash_byte(item).is_none()) {
                return Err(invalid_params());
            }
            Ok(())
        }
        _ => Err(invalid_params()),
    }
}

fn override_fixed_key(key: &str, len: usize) -> Result<(), RpcError> {
    override_fixed(&JsonVal::Str(key.to_string()), len)
}

fn override_slots(val: &JsonVal) -> Result<(), RpcError> {
    let JsonVal::Object(entries) = val else {
        return Err(invalid_params());
    };
    for (key, value) in entries {
        override_fixed_key(key, 32)?;
        override_fixed(value, 32)?;
    }
    Ok(())
}

fn override_code(val: &JsonVal) -> Result<(), RpcError> {
    match val {
        JsonVal::Str(text) => decode_raw_tx_hex(text.as_bytes())
            .map(|_| ())
            .map_err(|_| invalid_params()),
        JsonVal::Array(items) => {
            if items.iter().any(|item| hash_byte(item).is_none()) {
                return Err(invalid_params());
            }
            Ok(())
        }
        _ => Err(invalid_params()),
    }
}

/// One account row of the state overrides, in hl-node `AccountOverride`
/// field order; object form denies unknown/repeated fields, array form is
/// positional. `state` together with `stateDiff` is refused, as #115 does
/// when applying the overlay.
fn validate_account_override(val: &JsonVal) -> Result<(), RpcError> {
    // (balance, nonce, code, state, stateDiff, movePrecompileToAddress)
    let mut fields: [Option<&JsonVal>; 6] = [None; 6];
    match val {
        JsonVal::Object(entries) => {
            for (key, value) in entries {
                let index = match key.as_str() {
                    "balance" => 0,
                    "nonce" => 1,
                    "code" => 2,
                    "state" => 3,
                    "stateDiff" => 4,
                    "movePrecompileToAddress" => 5,
                    _ => return Err(invalid_params()),
                };
                if fields[index].replace(value).is_some() {
                    return Err(invalid_params());
                }
            }
        }
        JsonVal::Array(items) => {
            if items.len() > fields.len() {
                return Err(invalid_params());
            }
            for (slot, item) in fields.iter_mut().zip(items) {
                *slot = Some(item);
            }
        }
        _ => return Err(invalid_params()),
    }
    let present = |index: usize| fields[index].filter(|v| !matches!(v, JsonVal::Null));
    if let Some(balance) = present(0) {
        override_quantity(balance)?;
    }
    if let Some(nonce) = present(1) {
        override_quantity64(nonce)?;
    }
    if let Some(code) = present(2) {
        override_code(code)?;
    }
    if present(3).is_some() && present(4).is_some() {
        return Err(invalid_params());
    }
    if let Some(state) = present(3) {
        override_slots(state)?;
    }
    if let Some(diff) = present(4) {
        override_slots(diff)?;
    }
    if let Some(moved) = present(5) {
        override_fixed(moved, 20)?;
    }
    Ok(())
}

fn validate_state_overrides(val: &JsonVal) -> Result<(), RpcError> {
    match val {
        JsonVal::Null => Ok(()),
        JsonVal::Object(entries) => {
            for (address, account) in entries {
                override_fixed_key(address, 20)?;
                validate_account_override(account)?;
            }
            Ok(())
        }
        _ => Err(invalid_params()),
    }
}

/// Block overrides in hl-node `BlockOverrides` field order; unknown object
/// keys are ignored, a repeated known field (alias included) is an error.
fn validate_block_overrides(val: &JsonVal) -> Result<(), RpcError> {
    // number, difficulty, time, gasLimit, coinbase, random, baseFee,
    // blobBaseFee, beaconRoot, blockHash
    let mut fields: [Option<&JsonVal>; 10] = [None; 10];
    match val {
        JsonVal::Null => return Ok(()),
        JsonVal::Object(entries) => {
            for (key, value) in entries {
                let index = match key.as_str() {
                    "number" | "blockNumber" => 0,
                    "difficulty" => 1,
                    "time" | "timestamp" => 2,
                    "gasLimit" => 3,
                    "coinbase" | "feeRecipient" => 4,
                    "random" | "prevRandao" => 5,
                    "baseFee" | "baseFeePerGas" => 6,
                    "blobBaseFee" => 7,
                    "beaconRoot" | "parentBeaconBlockRoot" => 8,
                    "blockHash" => 9,
                    _ => continue,
                };
                if fields[index].replace(value).is_some() {
                    return Err(invalid_params());
                }
            }
        }
        JsonVal::Array(items) => {
            if items.len() > fields.len() {
                return Err(invalid_params());
            }
            for (slot, item) in fields.iter_mut().zip(items) {
                *slot = Some(item);
            }
        }
        _ => return Err(invalid_params()),
    }
    let present = |index: usize| fields[index].filter(|v| !matches!(v, JsonVal::Null));
    for index in [0, 1, 6, 7] {
        if let Some(value) = present(index) {
            override_quantity(value)?;
        }
    }
    for index in [2, 3] {
        if let Some(value) = present(index) {
            override_quantity64(value)?;
        }
    }
    if let Some(coinbase) = present(4) {
        override_fixed(coinbase, 20)?;
    }
    for index in [5, 8] {
        if let Some(value) = present(index) {
            override_fixed(value, 32)?;
        }
    }
    if let Some(hashes) = present(9) {
        let JsonVal::Object(entries) = hashes else {
            return Err(invalid_params());
        };
        for (number, hash) in entries {
            // #115 blockHash keys are decimal only.
            if number.is_empty()
                || !number.bytes().all(|b| b.is_ascii_digit())
                || number.parse::<u64>().is_err()
            {
                return Err(invalid_params());
            }
            override_fixed(hash, 32)?;
        }
    }
    Ok(())

fn parse_address_str(s: &str) -> Option<[u8; 20]> {
    let bytes = decode_raw_tx_hex(s.as_bytes()).ok()?;
    bytes.try_into().ok()
}

fn parse_address_param(val: Option<&JsonVal>) -> Result<[u8; 20], RpcError> {
    val.and_then(JsonVal::as_str)
        .and_then(parse_address_str)
        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))
}

fn parse_hash32_str(s: &str) -> Option<[u8; 32]> {
    let bytes = decode_raw_tx_hex(s.as_bytes()).ok()?;
    bytes.try_into().ok()
}

fn parse_hash32_param(val: Option<&JsonVal>) -> Result<[u8; 32], RpcError> {
    val.and_then(JsonVal::as_str)
        .and_then(parse_hash32_str)
        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))
}

// These four single-hash methods reach #115 0x298e150 via both the
// named visitor and 0x2d0fc60 -> 0x1d6b6b0 for positional requests.
fn parse_single_hash_param(val: Option<&JsonVal>) -> Result<[u8; 32], RpcError> {
    match val {
        Some(JsonVal::Array(items)) => {
            // At 0x2694568 a successful 33rd byte is a length error. A
            // failed probe is dropped, but 0x1d77cf0 must still see ']'.
            // Scalar errors consume the token. Containers leave the opener.
            let bytes = match items.as_slice() {
                [prefix @ .., last] if prefix.len() == 32
                    && !matches!(last, JsonVal::Array(_) | JsonVal::Object(_))
                    && hash_byte(last).is_none() => prefix,
                _ => items,
            };
            parse_fixed_bytes(bytes)
        }
        _ => parse_hash32_param(val),
    }
}

// 0x26944d0 reads 32 ordered bytes. The scalar reader at 0x1df1480
// accepts integer payloads below 256, excluding floating values like -0.
fn hash_byte(item: &JsonVal) -> Option<u8> {
    let JsonVal::Number(text) = item else { return None; };
    u8::try_from(json_unsigned_integer(text)?).ok()
}

fn parse_fixed_bytes(items: &[JsonVal]) -> Result<[u8; 32], RpcError> {
    let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
    let mut bytes = [0; 32];
    if items.len() != bytes.len() {
        return Err(invalid());
    }
    for (byte, item) in bytes.iter_mut().zip(items) {
        *byte = hash_byte(item).ok_or_else(invalid)?;
    }
    Ok(bytes)
}

// #115 Content U64 (tag 4) succeeds in the numeric arm at 0x21cfe6e.
// The fixed arm also accepts exactly 32 integer bytes through 0x26935b0.
// JSON decimals/exponents (including -0) produce floating content and fail both.
fn parse_slot_param(val: Option<&JsonVal>) -> Result<[u8; 32], RpcError> {
    let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
    match val {
        Some(JsonVal::Str(text)) => storage_slot_text::decode_storage_slot_text(text)
            .map_err(|_| invalid()),
        Some(JsonVal::Number(text)) => {
            let number = json_unsigned_integer(text).ok_or_else(invalid)?;
            let mut slot = [0; 32];
            slot[24..].copy_from_slice(&number.to_be_bytes());
            Ok(slot)
        }
        Some(JsonVal::Array(items)) => parse_fixed_bytes(items),
        _ => Err(invalid()),
    }
}

// Preserve JSON number classification despite JsonVal retaining number text.
// Strings deliberately use the separate, wider U256 grammar above.
fn json_unsigned_integer(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// Zero-dependency strict RFC-8259 JSON parser (depth-limited to 64 to prevent stack abuse).
pub fn parse_json(input: &str) -> Result<JsonVal, ()> {
    parse_requests(input).map(|(value, _)| value)
}

#[derive(Clone, Copy, Default)]
struct ParamsSource<'a> {
    raw: &'a [u8],
    duplicate: Option<&'a [u8]>,
    argument_prefix: &'a [u8],
    argument_start: usize,
}

impl<'a> ParamsSource<'a> {
    // 0x17030e8 runs map cleanup before fixing the original type error.
    // It skips whitespace and consumes '}' only for an empty object.
    fn through_argument(self) -> Option<&'a [u8]> {
        let argument = self.argument_prefix.get(self.argument_start..)?;
        if let Some(body) = argument.strip_prefix(b"{") {
            let next = body.trim_ascii_start();
            if !next.starts_with(b"}") {
                return Some(&self.argument_prefix[..self.argument_prefix.len() - next.len()]);
            }
        }
        Some(self.argument_prefix)
    }

    // 0x170586b fixes the position before array cleanup. Only accepted byte
    // integers precede this item, so each earlier comma separates two items.
    fn through_item(self, index: usize) -> Option<&'a [u8]> {
        let mut rest = self
            .argument_prefix
            .get(self.argument_start..)?
            .strip_prefix(b"[")?;
        for _ in 0..index {
            rest = &rest[rest.iter().position(|&b| b == b',')? + 1..];
        }
        // 0x17006b0 consumes scalars including the raw string escapes,
        // but reports map and sequence types before their opening delimiter.
        let bytes = rest.trim_ascii_start();
        let mut cursor = JsonParser {
            bytes,
            pos: 0,
            depth: 0,
            request_depth: 1,
            params_source: Vec::new(),
        };
        if !matches!(cursor.peek(), Some(b'[' | b'{')) {
            cursor.parse_val(false).ok()?;
        }
        Some(&self.argument_prefix[..self.argument_prefix.len() - bytes.len() + cursor.pos])
    }
}

// Keep lexical information for the last params key of each request.
// JsonVal alone cannot distinguish [] from [ ] after whitespace removal.
fn parse_requests(input: &str) -> Result<(JsonVal, Vec<ParamsSource<'_>>), ()> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
        request_depth: 1,
        params_source: Vec::new(),
    };
    p.skip_ws();
    if p.peek() == Some(b'[') {
        p.request_depth = 2;
    } else {
        p.params_source.push(ParamsSource::default());
    }
    let v = p.parse_val(false)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(());
    }
    Ok((v, p.params_source))
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    request_depth: usize,
    params_source: Vec<ParamsSource<'a>>,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_val(&mut self, is_params: bool) -> Result<JsonVal, ()> {
        if self.depth >= 64 {
            return Err(());
        }
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'"' => self.parse_str().map(JsonVal::Str),
            b'[' => self.parse_array(is_params),
            b'{' => self.parse_object(is_params),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, ()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(())
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        let hex = self.bytes.get(self.pos..self.pos + 4).ok_or(())?;
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(());
        }
        let hex_s = std::str::from_utf8(hex).map_err(|_| ())?;
        let code = u16::from_str_radix(hex_s, 16).map_err(|_| ())?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_str(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or(())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            let ch = if (0xD800..=0xDBFF).contains(&unit) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(());
                                }
                                let cp = 0x10000
                                    + ((u32::from(unit - 0xD800) << 10)
                                        | u32::from(low - 0xDC00));
                                char::from_u32(cp).ok_or(())?
                            } else {
                                char::from_u32(u32::from(unit)).ok_or(())?
                            };
                            out.push(ch);
                        }
                        _ => return Err(()),
                    }
                }
                c if c < 0x20 => return Err(()),
                c if c < 0x80 => out.push(c as char),
                _ => {
                    // Decode only the single UTF-8 codepoint (2..=4 bytes) in O(1).
                    let start = self.pos - 1;
                    let width = match b {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return Err(()),
                    };
                    let slice = self.bytes.get(start..start + width).ok_or(())?;
                    let ch = std::str::from_utf8(slice)
                        .map_err(|_| ())?
                        .chars()
                        .next()
                        .ok_or(())?;
                    self.pos = start + width;
                    out.push(ch);
                }
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<JsonVal, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek().ok_or(())? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
        Ok(JsonVal::Number(s.to_string()))
    }

    fn parse_array(&mut self, is_params: bool) -> Result<JsonVal, ()> {
        // 0x173f5b8 advances the positional parser base past '['.
        let argument_base = self.pos + 1;
        self.pos += 1;
        self.depth += 1;
        self.skip_ws();
        let first_start = self.pos;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            if self.depth == 1 {
                self.params_source.push(ParamsSource::default());
            }
            items.push(self.parse_val(false)?);
            if is_params && items.len() == 1 {
                let source = self.params_source.last_mut().ok_or(())?;
                source.argument_prefix = &self.bytes[argument_base..self.pos];
                source.argument_start = first_start - argument_base;
            }
            self.skip_ws();
            match self.peek().ok_or(())? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self, is_params: bool) -> Result<JsonVal, ()> {
        let object_start = self.pos;
        let mut seen_bytes = false;
        self.pos += 1;
        self.depth += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            let first_bytes = is_params && k == "bytes" && !seen_bytes;
            if is_params && k == "bytes" {
                if seen_bytes {
                    // 0x1700a47 skips whitespace after the key but leaves the
                    // colon unread. Preserve the first duplicate across later keys.
                    let source = self.params_source.last_mut().ok_or(())?;
                    source
                        .duplicate
                        .get_or_insert(&self.bytes[object_start..self.pos]);
                }
                seen_bytes = true;
            }
            self.pos += 1;
            self.skip_ws();
            let start = self.pos;
            let capture = self.depth == self.request_depth && k == "params";
            if capture {
                *self.params_source.last_mut().ok_or(())? = ParamsSource::default();
            }
            let v = self.parse_val(capture)?;
            if first_bytes {
                let source = self.params_source.last_mut().ok_or(())?;
                source.argument_prefix = &self.bytes[object_start..self.pos];
                source.argument_start = start - object_start;
            }
            if capture {
                self.params_source.last_mut().ok_or(())?.raw = &self.bytes[start..self.pos];
            }
            entries.push((k, v));
            self.skip_ws();
            match self.peek().ok_or(())? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => return Err(()),
            }
        }
    }
}

#[cfg(test)]
mod unknown_method_tests {
    use super::*;

    #[test]
    fn unknown_method_with_object_or_scalar_params_returns_method_not_found() {
        let mut server = EvmRpcServer::new(
            InMemoryEvmRpcBackend::new(ChainName::Mainnet),
            ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
        );

        let (status, body) = server.handle_http_body(
            br#"{"jsonrpc":"2.0","id":1,"method":"debug_traceBlock","params":{"tracer":"callTracer"}}"#,
        );
        assert_eq!(status, 200);
        assert_eq!(
            body,
            error_envelope("1", JSONRPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND)
        );

        let (status, body) = server.handle_http_body(
            br#"{"jsonrpc":"2.0","id":2,"method":"nonexistent_method","params":42}"#,
        );
        assert_eq!(status, 200);
        assert_eq!(
            body,
            error_envelope("2", JSONRPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND)
        );
    }
}
