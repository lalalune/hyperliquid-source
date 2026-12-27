//! Node #115 EVM JSON-RPC 2.0 request parser, batch/single dispatcher,
//! storage-backed 29-method handler set, and error envelope serializer.
//!
//! Target ELF: `artifacts/node/115/hl-node`
//! SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
//!
//! Grounded directly in node #115 `.text` and `.rodata`:
//! - `0x2e3cb60..0x2e3ed03` (`8,611 B`, `evm_rpc/src/method_router.rs`):
//!   - `0x2e3da67`: `0x100000` (`1,048,576` B = 1 MiB) limit of the replies of a batch.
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
use std::time::{Duration, Instant};

use evm::{
    compute_mode13_gas, keccak256, EvmStateAdapter, Mode13GasInput, BIG_BLOCK_GAS_LIMIT,
    SMALL_BLOCK_GAS_LIMIT,
};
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
use crate::request_admission::{admit, invalid_request, refused_batch, Member};
use crate::method_router::{
    MethodRouter, EVM_RPC_CORE_METHODS, EVM_RPC_EXTRA_METHODS, EVM_RPC_WRITE_FORWARD_METHOD,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_SERVER_ERROR,
};

/// Bytes a request body may have: `0x200000` (`0x2a5f03b`), as no code sets another limit.
pub const EVM_RPC_MAX_BODY_BYTES: usize = 0x20_0000;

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

    /// A transaction index: a JSON number or the text of one.
    pub fn as_u64_strict(&self) -> Option<u64> {
        match self {
            Self::Number(s) => s.parse::<u64>().ok(),
            Self::Str(s) => parse_index_text(s),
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

    fn no_more_params() -> Self {
        Self::with_data(
            JSONRPC_INVALID_PARAMS,
            MSG_INVALID_PARAMS,
            r#""No more params""#,
        )
    }

    fn invalid_params_at(detail: &str, consumed: &[u8]) -> Self {
        let Response::Error {
            data: Some(data), ..
        } = node115_raw_response_translation::invalid_params_at(detail, consumed)
        else {
            unreachable!("invalid_params_at constructs an error with serialized data")
        };
        Self::with_data(
            JSONRPC_INVALID_PARAMS,
            MSG_INVALID_PARAMS,
            String::from_utf8(data).expect("serialized JSON"),
        )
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
    pub state: EvmStateAdapter,
    /// Height from the live state read shared by eth_blockNumber, eth_feeHistory and
    /// eth_getLogs (#115 callback 0x2a3eb60). This can differ from the archive tip.
    /// Fixtures without separate live state use their greatest archived height.
    pub state_block_number: Option<u64>,
    pub blocks_by_number: BTreeMap<u64, RpcBlock>,
    pub hash_to_number: BTreeMap<[u8; 32], u64>,
    pub transactions: BTreeMap<[u8; 32], RpcTransaction>,
    pub receipts: BTreeMap<[u8; 32], RpcReceipt>,
    pub logs: Vec<RpcLog>,
    /// Archived header blooms keyed by block hash (row +0x100). Older in-memory
    /// fixtures can omit a bloom, in which case the scan checks the logs directly.
    pub header_blooms: BTreeMap<[u8; 32], [u8; 256]>,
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
            state: EvmStateAdapter::new(),
            state_block_number: None,
            blocks_by_number: BTreeMap::new(),
            hash_to_number: BTreeMap::new(),
            transactions: BTreeMap::new(),
            receipts: BTreeMap::new(),
            logs: Vec::new(),
            header_blooms: BTreeMap::new(),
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
        // A receipt's stored logs carry no locator of their own: the receipt
        // reply rebuilds it from the receipt metadata (`receipt_rpc_logs`).
        // Stamp the copies `eth_getLogs` scans the same way, with the
        // block-global `logIndex` after the earlier receipts in the block, or
        // placeholder locators filter the log out of its own block and report
        // stale fields (issue #18842). The scan still lets the block header's
        // hash and timestamp win.
        // Re-inserting under a different block leaves a hole in the old
        // block's logIndex sequence; capture it so both blocks restamp.
        let previous_block = self
            .receipts
            .get(&receipt.tx_hash)
            .map(|r| r.block_number)
            .filter(|b| *b != receipt.block_number);
        let first_log_index = self
            .receipts
            .values()
            .filter(|r| {
                r.tx_hash != receipt.tx_hash
                    && r.block_number == receipt.block_number
                    && r.tx_index < receipt.tx_index
            })
            .fold(0u64, |sum, r| sum.saturating_add(r.logs.len() as u64));
        // hl-node fills a block in transaction order: such a receipt replaces
        // nothing and moves no other log, so it needs no pass over the block.
        let replaces = self.receipts.contains_key(&receipt.tx_hash);
        let appends = !replaces
            && !self.receipts.values().any(|r| {
                r.block_number == receipt.block_number && r.tx_index >= receipt.tx_index
            });
        let timestamp = self.blocks_by_number.get(&receipt.block_number).map(|b| b.timestamp);
        // Re-inserting a receipt replaces its scanned copies instead of
        // duplicating them.
        if replaces {
            self.logs.retain(|log| log.tx_hash != Some(receipt.tx_hash));
        }
        for (offset, log) in receipt.logs.iter().enumerate() {
            self.logs.push(RpcLog {
                block_number: receipt.block_number,
                block_hash: receipt.block_hash,
                tx_hash: Some(receipt.tx_hash),
                tx_index: receipt.tx_index,
                log_index: first_log_index.saturating_add(offset as u64),
                block_timestamp: timestamp,
                removed: false,
                ..log.clone()
            });
        }
        self.transactions.insert(tx.hash, tx);
        let block_number = receipt.block_number;
        self.receipts.insert(receipt.tx_hash, receipt);
        if appends {
            return;
        }
        // Receipts can land out of tx order: restamp the whole block so
        // every scanned log keeps its block-global logIndex (tx 1 inserted
        // before tx 0 must not leave both starting at 0). A receipt moved
        // to another block also restamps its previous block, whose remaining
        // logs would otherwise keep a hole at the moved receipt's indices.
        for restamp_block in std::iter::once(block_number).chain(previous_block) {
            let mut first_by_tx: BTreeMap<[u8; 32], u64> = BTreeMap::new();
            let mut block_receipts: Vec<&RpcReceipt> = self
                .receipts
                .values()
                .filter(|r| r.block_number == restamp_block)
                .collect();
            block_receipts.sort_by_key(|r| r.tx_index);
            let mut next = 0u64;
            for r in block_receipts {
                first_by_tx.insert(r.tx_hash, next);
                next = next.saturating_add(r.logs.len() as u64);
            }
            let mut offset_by_tx: BTreeMap<[u8; 32], u64> = BTreeMap::new();
            for log in self.logs.iter_mut().filter(|log| log.block_number == restamp_block) {
                let Some(tx_hash) = log.tx_hash else { continue };
                let Some(first) = first_by_tx.get(&tx_hash) else { continue };
                let offset = offset_by_tx.entry(tx_hash).or_insert(0);
                log.log_index = first.saturating_add(*offset);
                *offset = offset.saturating_add(1);
            }
        }
    }

    pub fn latest_block_number(&self) -> u64 {
        self.state_block_number
            .or_else(|| self.blocks_by_number.keys().next_back().copied())
            .unwrap_or(0)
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
    /// Enforces the node #115 body cap `EVM_RPC_MAX_BODY_BYTES`, JSON-RPC 2.0
    /// single & batch semantics, and exact node #115 error envelopes. The limit of the replies of a batch is only in
    /// `hl-node`.
    pub fn handle_http_body(&mut self, body: &[u8]) -> (u16, String) {
        if body.len() > EVM_RPC_MAX_BODY_BYTES {
            return (
                413,
                "Failed to buffer the request body: length limit exceeded".to_owned(),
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
                if let Some(reply) = refused_batch(items.len()) {
                    return (200, reply);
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
            _ => (200, invalid_request("null")),
        }
    }

    fn handle_single_value(&mut self, req: &JsonVal, params_source: ParamsSource<'_>) -> String {
        let JsonVal::Object(fields) = req else {
            return invalid_request("null");
        };
        let members = fields.iter().filter_map(|(name, value)| match name.as_str() {
            "jsonrpc" => Some(Member::Version(value.as_str() == Some("2.0"))),
            "id" => Some(Member::Id(match value {
                JsonVal::Null | JsonVal::Str(_) => Some(value.to_compact_json()),
                JsonVal::Number(text) => text.parse::<u64>().ok().map(|id| id.to_string()),
                _ => None,
            })),
            "method" => Some(Member::Method(value.as_str().is_some())),
            "params" => Some(Member::Params),
            _ => None,
        });
        if let Err(reply) = admit(members) {
            return reply;
        }
        let field = |name| req.get_field(name).expect("an admitted request has it");
        let id_json = field("id").to_compact_json();
        let method_name = field("method").as_str().expect("an admitted method is a string");
        let method = self.router.get(method_name).copied();
        let supplied = req.get_field("params");
        if matches!(method, Ok(EVM_RPC_WRITE_FORWARD_METHOD)) {
            // 0x16b3fb8 collapses only the two bytes "[]". A missing slice
            // takes the same 0x173f7f8 constructor with quoted error data.
            // A null params value is the same absent slice (the sibling
            // dispatch below likewise treats None and Null alike), so it
            // must carry the same "No more params" data, not a bare error.
            if supplied.is_none()
                || matches!(supplied, Some(JsonVal::Null))
                || params_source.raw == b"[]"
            {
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
        } else if let (
            Ok(name @ ("eth_getBlockByNumber"
                | "eth_getBlockByHash"
                | "eth_getTransactionByBlockNumberAndIndex"
                | "eth_getTransactionByBlockHashAndIndex")),
            Some(JsonVal::Object(fields)),
        ) = (&method, supplied)
        {
            self.handle_block_pair_named(name, fields)
        } else {
            let Ok(canonical_method) = method else {
                return error_envelope(&id_json, JSONRPC_METHOD_NOT_FOUND, MSG_METHOD_NOT_FOUND);
            };
            let mut owned_params: Vec<JsonVal> = Vec::new();
            let params: &[JsonVal] = match supplied {
                None | Some(JsonVal::Null) => &[],
                Some(JsonVal::Array(arr)) => arr.as_slice(),
                // The #115 callbacks of the zero-argument methods release the
                // params without reading them (RE-011-i3922-static-replies,
                // RE-011-i3922-quantity-replies, RE-011-i3922-chain-id).
                Some(JsonVal::Object(_))
                    if matches!(
                        canonical_method,
                        "eth_blockNumber"
                            | "eth_chainId"
                            | "net_version"
                            | "web3_clientVersion"
                            | "eth_syncing"
                            | "eth_gasPrice"
                            | "eth_bigBlockGasPrice"
                            | "eth_maxPriorityFeePerGas"
                    ) =>
                {
                    &[]
                }
                Some(JsonVal::Object(fields))
                    if matches!(
                        canonical_method,
                        "eth_getBalance" | "eth_getTransactionCount" | "eth_getCode"
                    ) =>
                {
                    // Same #115 named visitor shape as eth_getStorageAt
                    // (storage_named): required `address`, optional
                    // `blockId`/`block_id` (null counts as absent), unknown
                    // fields skipped, duplicates rejected.
                    let (mut address, mut block) = (None, None);
                    for (name, value) in fields {
                        let slot = match name.as_str() {
                            "address" => &mut address,
                            "blockId" | "block_id" => &mut block,
                            _ => continue,
                        };
                        if slot.replace(value).is_some() {
                            return error_envelope(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                MSG_INVALID_PARAMS,
                            );
                        }
                    }
                    let Some(address) = address else {
                        return error_envelope(
                            &id_json,
                            JSONRPC_INVALID_PARAMS,
                            MSG_INVALID_PARAMS,
                        );
                    };
                    owned_params.push(address.clone());
                    if let Some(block) = block.filter(|v| !matches!(v, JsonVal::Null)) {
                        owned_params.push(block.clone());
                    }
                    owned_params.as_slice()
                }
                Some(JsonVal::Object(fields))
                    if matches!(canonical_method, "eth_call" | "eth_estimateGas") =>
                {
                    // #115 simulation visitor (RE-011-i3922-eth-call-visitor,
                    // modelled in hl-node evm_call.rs): required `request`,
                    // optional `block_id`/`blockId`, then plural
                    // `state_overrides`/`block_overrides` for eth_call or
                    // singular `state_override` for eth_estimateGas.
                    // Unknown fields are skipped, duplicates rejected, and
                    // a null optional field counts as absent.
                    let is_call = canonical_method == "eth_call";
                    let (mut request, mut block, mut state, mut block_overrides) =
                        (None, None, None, None);
                    for (name, value) in fields {
                        let slot = match name.as_str() {
                            "request" => &mut request,
                            "block_id" | "blockId" => &mut block,
                            "state_overrides" | "stateOverrides" if is_call => &mut state,
                            "state_override" | "stateOverride" if !is_call => &mut state,
                            "block_overrides" | "blockOverrides" if is_call => {
                                &mut block_overrides
                            }
                            _ => continue,
                        };
                        if slot.replace(value).is_some() {
                            return error_envelope(
                                &id_json,
                                JSONRPC_INVALID_PARAMS,
                                MSG_INVALID_PARAMS,
                            );
                        }
                    }
                    let Some(request) = request else {
                        return error_envelope(
                            &id_json,
                            JSONRPC_INVALID_PARAMS,
                            MSG_INVALID_PARAMS,
                        );
                    };
                    // Resolve to the positional form, keeping null
                    // placeholders so an override never shifts position
                    // when an earlier optional field is absent.
                    let block = block.filter(|v| !matches!(v, JsonVal::Null));
                    let state = state.filter(|v| !matches!(v, JsonVal::Null));
                    let block_overrides =
                        block_overrides.filter(|v| !matches!(v, JsonVal::Null));
                    owned_params.push(request.clone());
                    if block.is_some() || state.is_some() || block_overrides.is_some() {
                        owned_params.push(block.cloned().unwrap_or(JsonVal::Null));
                    }
                    if state.is_some() || block_overrides.is_some() {
                        owned_params.push(state.cloned().unwrap_or(JsonVal::Null));
                    }
                    if let Some(block_overrides) = block_overrides {
                        owned_params.push(block_overrides.clone());
                    }
                    owned_params.as_slice()
                }
                Some(JsonVal::Object(fields)) => {
                    // #115 single-field map visitors retain one decoded
                    // value and skip unrelated values. Reuse the typed positional read.
                    let keys: &[&str] = match canonical_method {
                        "eth_getBlockTransactionCountByNumber" | "eth_getSystemTxsByBlockNumber" => &["number"],
                        // 0x1ec4460, 0x1e6e3c0, 0x1e74760 and 0x1f16510
                        "eth_getBlockTransactionCountByHash" | "eth_getSystemTxsByBlockHash"
                        | "eth_getTransactionByHash" | "eth_getTransactionReceipt" => &["hash"],
                        "eth_getLogs" => &["filter"],
                        // 0x1f2ab10: the one field is `address`.
                        "eth_usingBigBlocks" => &["address"],
                        // 0x1e64540: both spellings are one field.
                        "eth_getBlockReceipts" => &["block_id", "blockId"],
                        _ => return error_envelope(&id_json, JSONRPC_INVALID_PARAMS, MSG_INVALID_PARAMS),
                    };
                    let mut values = fields.iter().filter(|(name, _)| keys.contains(&name.as_str()));
                    match (values.next(), values.next()) {
                        (Some((_, value)), None) => std::slice::from_ref(value),
                        _ => return error_envelope(&id_json, JSONRPC_INVALID_PARAMS, MSG_INVALID_PARAMS),
                    }
                }
                Some(_) => {
                    return error_envelope(&id_json, JSONRPC_INVALID_PARAMS, MSG_INVALID_PARAMS);
                }
            };
            self.dispatch_method(canonical_method, params, &params_source)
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

    fn dispatch_method(
        &mut self,
        method: &str,
        params: &[JsonVal],
        source: &ParamsSource<'_>,
    ) -> Result<String, RpcError> {
        // The hl-node typed visitors for the account/storage reads
        // (`parse_single_address`, `parse_address_opt_block`,
        // `parse_storage_params`) report an exhausted positional list as
        // MissingParams, which replies -32602 with data "No more params"
        // (rpc_params.rs), the same shape eth_sendRawTransaction already
        // uses here for missing/null/[] params. A named object missing its
        // field never reaches dispatch and stays a bare -32602, as in
        // hl-node. For eth_getStorageAt the slot is read before the address
        // text is validated, so ["0xzz"] is missing-params too, while a
        // non-string address fails deserialization first and stays bare.
        let missing_required = (matches!(
            method,
            "eth_usingBigBlocks"
                | "eth_getBalance"
                | "eth_getTransactionCount"
                | "eth_getCode"
                | "eth_getStorageAt"
        ) && params.is_empty())
            || (method == "eth_getStorageAt" && matches!(params, [JsonVal::Str(_)]));
        if missing_required {
            return Err(RpcError::no_more_params());
        }
        match method {
            "eth_blockNumber" => Ok(format!(r#""{:#x}""#, self.backend.latest_block_number())),
            "eth_chainId" => Ok(format!(r#""{:#x}""#, evm_chain_id_for(self.backend.chain))),
            "net_version" => Ok(format!(r#""{}""#, evm_chain_id_for(self.backend.chain))),
            "web3_clientVersion" => Ok(json_quote(&format!(
                "hyperliquid evm {:?}",
                self.backend.chain
            ))),
            // Constant on #115: `0x2d00f80` stores the payload `Ok(false)` at `0x2d00fd2`
            // and never reads the server.
            "eth_syncing" => Ok("false".to_string()),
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
            // Constant on #115: `0x2d01090` stores `Ok(U256::ZERO)` at `0x2d010e2..0x2d010f3`.
            "eth_maxPriorityFeePerGas" => Ok(r#""0x0""#.to_string()),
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
                    decode_block_id(blk)?;
                }
                let bal = self.backend.state.account(&addr).map_or(0, |a| a.balance);
                Ok(format!(r#""{bal:#x}""#))
            }
            "eth_getTransactionCount" => {
                let addr = parse_address_param(params.first())?;
                if let Some(blk) = params.get(1) {
                    decode_block_id(blk)?;
                }
                let nonce = self.backend.state.account(&addr).map_or(0, |a| a.nonce);
                Ok(format!(r#""{nonce:#x}""#))
            }
            "eth_getCode" => {
                let addr = parse_address_param(params.first())?;
                if let Some(blk) = params.get(1) {
                    decode_block_id(blk)?;
                }
                let code = self.backend.state.code_at(&addr).unwrap_or(&[]);
                Ok(json_quote(&encode_0x_bytes(code)))
            }
            "eth_getStorageAt" => {
                let addr = parse_address_param(params.first())?;
                let slot = parse_slot_param(params.get(1))?;
                if let Some(blk) = params.get(2) {
                    decode_block_id(blk)?;
                }
                let val = self.backend.state.storage_peek(&addr, &slot);
                Ok(json_quote(&encode_0x_bytes(&val)))
            }
            "eth_getBlockByNumber" => {
                let selector = params
                    .first()
                    .ok_or_else(|| source.missing_block_selector())?
                    .as_str()
                    .and_then(|text| parse_number_text(text).ok())
                    .and_then(crate::block_read::BlockSelector::from_number)
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?;
                let full_txs = source.block_full(params.get(1))?;
                Ok(match self.backend.read_block_115(selector)? {
                    Some(b) => self.format_block_json(b, full_txs),
                    None => "null".to_string(),
                })
            }
            "eth_getBlockByHash" => {
                // Same B256 reader as the other by-hash methods: the 32-byte
                // array form is accepted, not only the hex string.
                let first = params
                    .first()
                    .ok_or_else(|| source.missing_block_selector())?;
                let hash = parse_single_hash_param(Some(first))?;
                let full_txs = source.block_full(params.get(1))?;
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
                Ok(match (block, tx) {
                    // Locator from the containing block and the requested
                    // index, not the stored row's (possibly stale) fields.
                    (Some(b), Some(t)) => {
                        format_tx_at(t, &b.hash, b.number, idx as u64, Some(b.base_fee_per_gas))
                    }
                    _ => "null".to_string(),
                })
            }
            "eth_getTransactionByBlockHashAndIndex" => {
                // The outer poll decodes this hash through 0x2d0fc60, the same
                // entry as the single-hash methods, so a 32-byte array hash is
                // accepted here too, not only the hex-string form.
                let hash = parse_single_hash_param(params.first())?;
                let idx = params
                    .get(1)
                    .and_then(JsonVal::as_u64_strict)
                    .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?
                    as usize;
                let block = self.backend.block_by_hash_115(&hash)?;
                let tx = block
                    .and_then(|b| b.tx_hashes.get(idx))
                    .and_then(|h| self.backend.transactions.get(h));
                Ok(match (block, tx) {
                    (Some(b), Some(t)) => {
                        format_tx_at(t, &b.hash, b.number, idx as u64, Some(b.base_fee_per_gas))
                    }
                    _ => "null".to_string(),
                })
            }
            "eth_getTransactionReceipt" => {
                let hash = parse_single_hash_param(params.first())?;
                // #115 0x2a2712c looks up a (height, index) pair. The archive reads that
                // height before checking either index. This backend stores the pair on the
                // transaction and represents the block's parallel rows by hash.
                let Some(position) = self.backend.transactions.get(&hash) else {
                    return Ok("null".to_string());
                };
                let height = position.block_number;
                let block = self.backend.blocks_by_number.get(&height).ok_or_else(|| invalid_block_height(height))?;
                let receipt = self.backend.receipt_at(block, height, position.tx_index)?;
                Ok(receipt.unwrap_or_else(|| "null".to_string()))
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
                // The BlockId reader 0x26e32c0 also takes an object (0x26e33b7): `blockHash`
                // with an optional bool `requireCanonical`, or `blockNumber` alone. Repeated
                // or mixed keys and any other key (0x26e3cec) are errors. The handler never
                // reads the `requireCanonical` byte (state +0xb1): 0x2a23c63 passes only the
                // 32 hash bytes from +0xb2 to the lookup.
                let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
                let selector = match blk_param {
                    JsonVal::Str(text) => {
                        match parse_block_id_text(text).map_err(|_| invalid())? {
                            BlockIdText::Hash(h) => match self.backend.hash_to_number.get(&h) {
                                Some(&n) => crate::block_read::BlockSelector::Number(n),
                                None => return Ok("null".to_string()),
                            },
                            BlockIdText::Number(sel) => {
                                crate::block_read::BlockSelector::from_number(sel)
                                    .ok_or_else(invalid)?
                            }
                        }
                    }
                    JsonVal::Object(fields) => {
                        let mut block_hash = None;
                        let mut block_number = None;
                        let mut require_canonical = None;
                        for (name, value) in fields {
                            let slot = match name.as_str() {
                                "blockHash" => &mut block_hash,
                                "blockNumber" => &mut block_number,
                                "requireCanonical" => &mut require_canonical,
                                _ => return Err(invalid()),
                            };
                            if slot.replace(value).is_some() {
                                return Err(invalid());
                            }
                        }
                        match (block_hash, block_number, require_canonical) {
                            (Some(hash), None, require) => {
                                if require.is_some_and(|value| value.as_bool().is_none()) {
                                    return Err(invalid());
                                }
                                // 0x26e3776 reads the hash through 0x298e150.
                                let hash = parse_single_hash_param(Some(hash))?;
                                let Some(&n) = self.backend.hash_to_number.get(&hash) else {
                                    return Ok("null".to_string());
                                };
                                crate::block_read::BlockSelector::Number(n)
                            }
                            (None, Some(number), None) => {
                                let text = number.as_str().ok_or_else(invalid)?;
                                let sel = parse_number_text(text).map_err(|_| invalid())?;
                                crate::block_read::BlockSelector::from_number(sel)
                                    .ok_or_else(invalid)?
                            }
                            _ => return Err(invalid()),
                        }
                    }
                    _ => return Err(invalid()),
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
                for index in 0..blk.tx_hashes.len() {
                    replies.extend(self.backend.receipt_at(blk, blk.number, index as u64)?);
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
            decode_block_id(block)?;
        }
        let value = self.backend.state.storage_peek(&address, &slot);
        Ok(json_quote(&encode_0x_bytes(&value)))
    }

    /// Named parameters of the reads with two fields. The #115 readers are `0x1f8bba0`
    /// (`number`, `full`), `0x1f4cb80` (`hash`, `full`), `0x1ebbd40` (`number`, `index`) and
    /// `0x1f1ee60` (`hash`, `index`). Both fields are required and may not repeat, and other
    /// keys are skipped. The typed positional read checks the values.
    fn handle_block_pair_named(
        &mut self,
        method: &str,
        fields: &[(String, JsonVal)],
    ) -> Result<String, RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let keys = match method {
            "eth_getBlockByNumber" => ["number", "full"],
            "eth_getBlockByHash" => ["hash", "full"],
            "eth_getTransactionByBlockNumberAndIndex" => ["number", "index"],
            _ => ["hash", "index"],
        };
        let mut values = [None, None];
        for (name, value) in fields {
            if let Some(slot) = keys.iter().position(|key| key == name) {
                if values[slot].replace(value).is_some() {
                    return Err(invalid());
                }
            }
        }
        let [Some(selector), Some(second)] = values else {
            return Err(invalid());
        };
        self.dispatch_method(
            method,
            &[selector.clone(), second.clone()],
            &ParamsSource::default(),
        )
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

        // The explicit-number branch at 0x2a1fea4 skips the shared state read.
        let latest = newest_sel.number.unwrap_or_else(|| self.backend.latest_block_number());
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

    /// Calldata of a call request. `data` and `input` are aliases for the
    /// same bytes (hl-node `http_server/evm_call.rs` `parse_sim_params`):
    /// when both are present they must decode to identical bytes, otherwise
    /// the request is invalid params. Picking one silently would estimate
    /// (or call with) different calldata than the client also supplied --
    /// e.g. `data:"0x"` with a full `input` payload estimated as a plain
    /// 21_000 transfer.
    fn call_request_data(obj: &JsonVal) -> Result<Vec<u8>, RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        // A repeated alias is invalid params, not last-wins: hl-node's typed
        // RawCallRequest deserialization rejects duplicate fields (#115
        // 0x1e28583), while get_field would silently drop the earlier value
        // (estimating dropped calldata as a plain transfer, or accepting a
        // malformed first value shadowed by a valid second one).
        if let JsonVal::Object(fields) = obj {
            for alias in ["data", "input"] {
                if fields.iter().filter(|(name, _)| name == alias).count() > 1 {
                    return Err(invalid());
                }
            }
        }
        let decode = |value: Option<&JsonVal>| -> Result<Option<Vec<u8>>, RpcError> {
            match value {
                None | Some(JsonVal::Null) => Ok(None),
                Some(JsonVal::Str(text)) => {
                    decode_raw_tx_hex(text.as_bytes()).map(Some).map_err(|_| invalid())
                }
                Some(_) => Err(invalid()),
            }
        };
        match (decode(obj.get_field("data"))?, decode(obj.get_field("input"))?) {
            (Some(data), Some(input)) if data != input => Err(invalid()),
            (Some(data), _) => Ok(data),
            (None, Some(input)) => Ok(input),
            (None, None) => Ok(Vec::new()),
        }
    }

    /// #115 `Vec<SignedAuthorization>::deserialize` (`0x1e37810 -> 0x26874f0 ->
    /// 0x1e24f80`, flattened `Authorization` at `0x26fb120`):
    /// - Entry must be a JSON object (`0x1e24ffd: cmp esi, 0x7b`).
    /// - Required fields: `chainId` (ruint U256, `0x1fd2600 -> 0x29fe3b0`),
    ///   `address` (exact 20B hex or 20B array, `0x1fd60f0`), `nonce` (ruint u64,
    ///   `0x1fe7720`), `r` & `s` (ruint U256, `0x1e254e6`/`0x1e2554f -> 0x29ff420`),
    ///   and at least one non-null `yParity` or `v` (ruint U8, `0x22a7090 ->
    ///   0x29fee40`; `0x268769c..0x26876ad` prefers `yParity` and errors
    ///   `"missing yParity or v"` at `0x26877e7` if both are absent/null).
    /// - Duplicate known fields are rejected (`0x2e31fb0` / `0x26fb6d8`);
    ///   unknown fields are ignored (`0x26fb399 -> 0x21d8eb0` `IgnoredAny`).
    fn validate_authorization_list(obj: &JsonVal) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let items = match obj.get_field("authorizationList") {
            None | Some(JsonVal::Null) => return Ok(()),
            Some(JsonVal::Array(items)) => items,
            Some(_) => return Err(invalid()),
        };
        for item in items {
            let JsonVal::Object(fields) = item else {
                return Err(invalid());
            };
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            let mut has_chain_id = false;
            let mut has_address = false;
            let mut has_nonce = false;
            let mut has_r = false;
            let mut has_s = false;
            let mut has_y_parity = false;
            let mut has_v = false;
            for (name, value) in fields {
                let field = name.as_str();
                let known = matches!(
                    field,
                    "chainId" | "address" | "nonce" | "r" | "s" | "yParity" | "v"
                );
                if !known {
                    // 0x26fb399 -> 0x21d8eb0 (IgnoredAny) skips unknown fields.
                    continue;
                }
                if !seen.insert(field) {
                    return Err(invalid());
                }
                match field {
                    "chainId" => {
                        Self::validate_quantity(value, 256)?;
                        has_chain_id = true;
                    }
                    "address" => {
                        Self::validate_fixed(value, 20)?;
                        has_address = true;
                    }
                    "nonce" => {
                        Self::validate_quantity(value, 64)?;
                        has_nonce = true;
                    }
                    "r" => {
                        Self::validate_quantity(value, 256)?;
                        has_r = true;
                    }
                    "s" => {
                        Self::validate_quantity(value, 256)?;
                        has_s = true;
                    }
                    "yParity" => {
                        if !matches!(value, JsonVal::Null) {
                            Self::validate_quantity(value, 8)?;
                            has_y_parity = true;
                        }
                    }
                    "v" => {
                        if !matches!(value, JsonVal::Null) {
                            Self::validate_quantity(value, 8)?;
                            has_v = true;
                        }
                    }
                    _ => unreachable!(),
                }
            }
            if !(has_chain_id
                && has_address
                && has_nonce
                && has_r
                && has_s
                && (has_y_parity || has_v))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    /// The #115 simulation visitor caps `eth_call` at request, block,
    /// state overrides and block overrides, and `eth_estimateGas` at
    /// request, block and state override. Override values deserialize into
    /// the typed shapes modelled in `hl-node` `state_overrides.rs` and
    /// `block_overrides.rs`; a malformed override is invalid params, not a
    /// successful call computed without it.
    fn parse_quantity_word(value: &JsonVal, max_bits: u32) -> Result<[u8; 32], RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let word = match value {
            JsonVal::Number(text) => {
                let number = json_unsigned_integer(text).ok_or_else(invalid)?;
                let mut word = [0; 32];
                word[24..].copy_from_slice(&number.to_be_bytes());
                word
            }
            JsonVal::Str(text) => {
                // Same padding rule as the #115 Quantity reader: a 64-digit
                // string must not be read as a bare fixed hex word.
                let padded = match (text.len(), text.get(..2)) {
                    (64, Some(radix @ ("0b" | "0B"))) => format!("{radix}0{}", &text[2..]),
                    (64, Some("0x" | "0X" | "0o" | "0O")) => text.clone(),
                    (64, _) => format!("0{text}"),
                    _ => text.clone(),
                };
                storage_slot_text::decode_storage_slot_text(&padded).map_err(|_| invalid())?
            }
            _ => return Err(invalid()),
        };
        let keep = (max_bits / 8) as usize;
        if word[..32 - keep].iter().any(|byte| *byte != 0) {
            return Err(invalid());
        }
        Ok(word)
    }

    fn validate_quantity(value: &JsonVal, max_bits: u32) -> Result<(), RpcError> {
        Self::parse_quantity_word(value, max_bits).map(|_| ())
    }

    /// #115 AccessList::deserialize (0x1e2b8f0 -> 0x2684490 -> 0x1f99770
    /// alloy_eips::eip2930::AccessListItem):
    /// - Object form ignores unknown fields (0x1f9999a -> 0x1d75560 IgnoredAny),
    ///   rejects duplicate `address`/`storageKeys`, and requires BOTH `address`
    ///   and `storageKeys` (0x1f99bdd "storageKeys" -> 0x1f99c08 "missing field").
    /// - Array form requires 2 elements `[address, storageKeys]` (0x5d29ea
    ///   "struct AccessListItem with 2 elements").
    /// - `address` uses 0x298d2f0 (exact 20-byte hex optional 0x, or 20-byte array).
    /// - `storageKeys` uses 0x1e398d0 -> 0x298e150 (array of exact 32-byte hex
    ///   optional 0x, or 32-byte array).
    fn validate_access_list(value: &JsonVal) -> Result<(u64, u64), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let JsonVal::Array(entries) = value else {
            return Err(invalid());
        };
        let validate_keys = |keys_val: &JsonVal| -> Result<u64, RpcError> {
            let JsonVal::Array(keys) = keys_val else {
                return Err(invalid());
            };
            for key in keys {
                Self::validate_fixed(key, 32)?;
            }
            Ok(keys.len() as u64)
        };
        let mut slots = 0u64;
        for entry in entries {
            match entry {
                JsonVal::Object(fields) => {
                    let mut address: Option<&JsonVal> = None;
                    let mut storage_keys: Option<&JsonVal> = None;
                    for (name, val) in fields {
                        match name.as_str() {
                            "address" => {
                                if address.replace(val).is_some() {
                                    return Err(invalid());
                                }
                            }
                            "storageKeys" => {
                                if storage_keys.replace(val).is_some() {
                                    return Err(invalid());
                                }
                            }
                            // 0x1f9999a calls 0x1d75560 (IgnoredAny) for unknown fields.
                            _ => {}
                        }
                    }
                    let addr = address.ok_or_else(invalid)?;
                    let keys = storage_keys.ok_or_else(invalid)?;
                    Self::validate_fixed(addr, 20)?;
                    slots += validate_keys(keys)?;
                }
                JsonVal::Array(items) => {
                    if items.len() != 2 {
                        return Err(invalid());
                    }
                    Self::validate_fixed(&items[0], 20)?;
                    slots += validate_keys(&items[1])?;
                }
                _ => return Err(invalid()),
            }
        }
        Ok((entries.len() as u64, slots))
    }

    /// #115 TransactionRequest::deserialize (0x1e26230..0x1e28e9d, 14-field jump
    /// table 0x5cfd88) plus fee-conflict validation (.rodata 0x941260 / 0x941518):
    /// - Rejects duplicate occurrences of any of the 14 known fields (0x2e31fb0).
    /// - `from`/`to`: Address/TxKind (0x298d2f0 / 0x26e5b70 -> exact 20B hex or 20B array).
    /// - `gas`/`nonce`/`chainId`: ruint u64 (0x29a0530 -> 0x29ffb40).
    /// - `type`: ruint u8 (0x29aec70 -> 0x29fee40 + cmp rax, 0x100).
    /// - `value`: ruint U256 (0x22a8980 -> 0x29ff420).
    /// - `gasPrice`/`maxFeePerGas`/`maxPriorityFeePerGas`/`maxFeePerBlobGas`:
    ///   ruint u128 (0x29aeb00 -> 0x2a00130).
    /// - `blobVersionedHashes`: Vec<B256> (0x22ad210 -> 0x1e398d0 -> 0x298e150).
    /// - `accessList`: AccessList (0x1e2b8f0 -> 0x2684490 -> 0x1f99770).
    /// - Rejects gasPrice combined with maxFeePerGas/maxPriorityFeePerGas (0x941260)
    ///   and maxPriorityFeePerGas > maxFeePerGas (0x941518 / 0x941f2e).
    fn validate_call_request(obj: &JsonVal) -> Result<(u64, u64), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let JsonVal::Object(entries) = obj else {
            return Err(invalid());
        };
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut gas_price = false;
        let mut max_fee: Option<[u8; 32]> = None;
        let mut max_priority: Option<[u8; 32]> = None;
        let mut access_counts = (0u64, 0u64);
        for (name, value) in entries {
            let field = name.as_str();
            let is_known = matches!(
                field,
                "from"
                    | "to"
                    | "gasPrice"
                    | "maxFeePerGas"
                    | "maxPriorityFeePerGas"
                    | "maxFeePerBlobGas"
                    | "gas"
                    | "value"
                    | "nonce"
                    | "chainId"
                    | "accessList"
                    | "type"
                    | "blobVersionedHashes"
                    | "authorizationList"
            );
            if !is_known {
                continue;
            }
            if !seen.insert(field) {
                return Err(invalid());
            }
            if matches!(value, JsonVal::Null) {
                continue;
            }
            match field {
                "from" | "to" => Self::validate_fixed(value, 20)?,
                "gas" | "nonce" | "chainId" => Self::validate_quantity(value, 64)?,
                "type" => Self::validate_quantity(value, 8)?,
                "value" => Self::validate_quantity(value, 256)?,
                "gasPrice" => {
                    Self::validate_quantity(value, 128)?;
                    gas_price = true;
                }
                "maxFeePerGas" => {
                    max_fee = Some(Self::parse_quantity_word(value, 128)?);
                }
                "maxPriorityFeePerGas" => {
                    max_priority = Some(Self::parse_quantity_word(value, 128)?);
                }
                "maxFeePerBlobGas" => Self::validate_quantity(value, 128)?,
                "blobVersionedHashes" => {
                    let JsonVal::Array(hashes) = value else {
                        return Err(invalid());
                    };
                    for hash in hashes {
                        Self::validate_fixed(hash, 32)?;
                    }
                }
                "accessList" => {
                    access_counts = Self::validate_access_list(value)?;
                }
                "authorizationList" => {}
                _ => unreachable!(),
            }
        }
        if gas_price && (max_fee.is_some() || max_priority.is_some()) {
            return Err(invalid());
        }
        if let (Some(fee), Some(priority)) = (max_fee, max_priority) {
            if priority > fee {
                return Err(invalid());
            }
        }
        Ok(access_counts)
    }

    fn validate_fixed(value: &JsonVal, bytes: usize) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let valid = match value {
            JsonVal::Str(text) => {
                let digits = text.strip_prefix("0x").unwrap_or(text);
                digits.len() == 2 * bytes && digits.bytes().all(|b| b.is_ascii_hexdigit())
            }
            JsonVal::Array(items) => {
                items.len() == bytes && items.iter().all(|item| hash_byte(item).is_some())
            }
            _ => false,
        };
        valid.then_some(()).ok_or_else(invalid)
    }

    fn validate_code(value: &JsonVal, apply: bool) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let code: Vec<u8> = match value {
            JsonVal::Str(text) => decode_raw_tx_hex(text.as_bytes()).map_err(|_| invalid())?,
            JsonVal::Array(items) => items
                .iter()
                .map(|item| hash_byte(item).ok_or_else(invalid))
                .collect::<Result<_, _>>()?,
            _ => return Err(invalid()),
        };
        // Code starting `ef01` must have 23 bytes and version 0; #115 refuses the
        // rest with these texts (RE-012-i11361-state-overrides). That refusal is
        // hl-node's apply stage (`check_code`), so it only runs for the entry
        // that survives a repeated account; the hex/array reader above runs for
        // every entry, replaced or not.
        if apply && code.starts_with(&[0xef, 0x01]) {
            if code.len() != 23 {
                return Err(RpcError::invalid_params(
                    "Invalid bytecode: Eip7702 is not 23 bytes long",
                ));
            }
            if code[2] != 0 {
                return Err(RpcError::invalid_params(
                    "Invalid bytecode: Unsupported Eip7702 version.",
                ));
            }
        }
        Ok(())
    }

    fn validate_slots(value: &JsonVal) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        let JsonVal::Object(entries) = value else {
            return Err(invalid());
        };
        for (key, slot) in entries {
            Self::validate_fixed(&JsonVal::Str(key.clone()), 32)?;
            Self::validate_fixed(slot, 32)?;
        }
        Ok(())
    }

    fn validate_account_override(
        account: &str,
        value: &JsonVal,
        apply: bool,
    ) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        // Field order of the array form, as in hl-node AccountOverride.
        let fields: [Option<&JsonVal>; 6] = match value {
            JsonVal::Array(items) => {
                if items.len() > 6 {
                    return Err(invalid());
                }
                let mut fields = [None; 6];
                for (slot, item) in fields.iter_mut().zip(items) {
                    *slot = Some(item);
                }
                fields
            }
            JsonVal::Object(entries) => {
                let mut fields = [None; 6];
                for (name, item) in entries {
                    let index = match name.as_str() {
                        "balance" => 0,
                        "nonce" => 1,
                        "code" => 2,
                        "state" => 3,
                        "stateDiff" => 4,
                        "movePrecompileToAddress" => 5,
                        _ => return Err(invalid()),
                    };
                    if fields[index].replace(item).is_some() {
                        return Err(invalid());
                    }
                }
                fields
            }
            _ => return Err(invalid()),
        };
        let present = |index: usize| fields[index].filter(|v| !matches!(v, JsonVal::Null));
        if let Some(balance) = present(0) {
            Self::validate_quantity(balance, 256)?;
        }
        if let Some(nonce) = present(1) {
            Self::validate_quantity(nonce, 64)?;
        }
        if let Some(code) = present(2) {
            Self::validate_code(code, apply)?;
        }
        if let Some(state) = present(3) {
            Self::validate_slots(state)?;
        }
        if let Some(diff) = present(4) {
            Self::validate_slots(diff)?;
        }
        if let Some(moved) = present(5) {
            Self::validate_fixed(moved, 20)?;
        }
        // #115 reads both maps, then refuses to apply them together with
        // this text (hl-node state_overrides.rs apply); a malformed field
        // above is refused first, as in its reader. Only the last entry of a
        // repeated account is applied.
        if apply && present(3).is_some() && present(4).is_some() {
            let digits = account.strip_prefix("0x").unwrap_or(account);
            return Err(RpcError::invalid_params(format!(
                "account 0x{} has both 'state' and 'stateDiff'",
                digits.to_ascii_lowercase()
            )));
        }
        Ok(())
    }

    fn validate_state_overrides(value: &JsonVal) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        match value {
            JsonVal::Null => Ok(()),
            JsonVal::Object(entries) => {
                // hl-node reads the map into `BTreeMap<Fixed<20>, _>`: a
                // repeated account (in any accepted spelling) replaces the
                // earlier entry, so apply-stage refusals only see the last
                // entry per account. Reader-stage validation still runs for
                // every entry, as deserialization does.
                let account_key = |account: &str| {
                    account
                        .strip_prefix("0x")
                        .unwrap_or(account)
                        .to_ascii_lowercase()
                };
                let last_entry: std::collections::HashMap<String, usize> = entries
                    .iter()
                    .enumerate()
                    .map(|(index, (account, _))| (account_key(account), index))
                    .collect();
                for (index, (account, change)) in entries.iter().enumerate() {
                    Self::validate_fixed(&JsonVal::Str(account.clone()), 20)?;
                    let apply = last_entry.get(&account_key(account)) == Some(&index);
                    Self::validate_account_override(account, change, apply)?;
                }
                Ok(())
            }
            _ => Err(invalid()),
        }
    }

    fn validate_block_overrides(value: &JsonVal) -> Result<(), RpcError> {
        let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
        // Field order of the array form, as in hl-node BlockOverrides.
        // Unknown object keys are ignored; a repeated known field, by
        // either name, is an error even when it is null.
        let fields: [Option<&JsonVal>; 10] = match value {
            JsonVal::Null => return Ok(()),
            JsonVal::Array(items) => {
                if items.len() > 10 {
                    return Err(invalid());
                }
                let mut fields = [None; 10];
                for (slot, item) in fields.iter_mut().zip(items) {
                    *slot = Some(item);
                }
                fields
            }
            JsonVal::Object(entries) => {
                let mut fields = [None; 10];
                for (name, item) in entries {
                    let index = match name.as_str() {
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
                    if fields[index].replace(item).is_some() {
                        return Err(invalid());
                    }
                }
                fields
            }
            _ => return Err(invalid()),
        };
        let present = |index: usize| fields[index].filter(|v| !matches!(v, JsonVal::Null));
        for index in [0, 1, 6, 7] {
            if let Some(quantity) = present(index) {
                Self::validate_quantity(quantity, 256)?;
            }
        }
        for index in [2, 3] {
            if let Some(quantity) = present(index) {
                Self::validate_quantity(quantity, 64)?;
            }
        }
        if let Some(coinbase) = present(4) {
            Self::validate_fixed(coinbase, 20)?;
        }
        for index in [5, 8] {
            if let Some(hash) = present(index) {
                Self::validate_fixed(hash, 32)?;
            }
        }
        if let Some(hashes) = present(9) {
            let JsonVal::Object(entries) = hashes else {
                return Err(invalid());
            };
            for (number, hash) in entries {
                // blockHash keys are decimal only.
                if number.is_empty()
                    || !number.bytes().all(|b| b.is_ascii_digit())
                    || number.parse::<u64>().is_err()
                {
                    return Err(invalid());
                }
                Self::validate_fixed(hash, 32)?;
            }
        }
        Ok(())
    }

    fn handle_eth_call(&mut self, params: &[JsonVal]) -> Result<String, RpcError> {
        if params.len() > 4 {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        }
        let Some(obj @ JsonVal::Object(_)) = params.first() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        let _ = Self::call_request_data(obj)?;
        let _ = Self::validate_call_request(obj)?;
        Self::validate_authorization_list(obj)?;
        if let Some(blk) = params.get(1) {
            decode_block_id(blk)?;
        }
        if let Some(overrides) = params.get(2) {
            Self::validate_state_overrides(overrides)?;
        }
        if let Some(overrides) = params.get(3) {
            Self::validate_block_overrides(overrides)?;
        }
        if self.limiter.try_acquire(LimiterSelector::CallOrEstimateGas) != PermitOutcome::Acquired {
            return Err(RpcError::server("expensive call rate limit exceeded"));
        }
        let outcome = match &self.backend.call_result_override {
            Some(Ok(bytes)) => Ok(json_quote(&encode_0x_bytes(bytes))),
            Some(Err(msg)) => Err(RpcError::server(msg.clone())),
            None => Ok(r#""0x""#.to_string()),
        };
        self.limiter.release(LimiterSelector::CallOrEstimateGas);
        outcome
    }

    fn handle_eth_estimate_gas(&mut self, params: &[JsonVal]) -> Result<String, RpcError> {
        if params.len() > 3 {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        }
        let Some(obj @ JsonVal::Object(_)) = params.first() else {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        };
        // Decoded before the permit, then ignored: every estimate runs on the current state.
        if let Some(block) = params.get(1) {
            decode_block_id(block)?;
        }
        if let Some(overrides) = params.get(2) {
            Self::validate_state_overrides(overrides)?;
        }
        let data = Self::call_request_data(obj)?;
        let (access_addresses, access_slots) = Self::validate_call_request(obj)?;
        Self::validate_authorization_list(obj)?;
        if self.limiter.try_acquire(LimiterSelector::CallOrEstimateGas) != PermitOutcome::Acquired {
            return Err(RpcError::server("expensive call rate limit exceeded"));
        }
        let outcome = match &self.backend.estimate_gas_override {
            Some(Ok(gas)) => Ok(format!(r#""{gas:#x}""#)),
            Some(Err(msg)) => Err(RpcError::server(msg.clone())),
            None => (|| {
                let is_create = obj.get_field("to").is_none()
                    || matches!(obj.get_field("to"), Some(JsonVal::Null));
                // The estimate must cover intrinsic gas: calldata tokens,
                // access-list entries, authorizations, and (for creates)
                // initcode words, under the same mode-13 schedule admission
                // uses, plus the EIP-7623 floor. A flat 21_000/53_000 is
                // below intrinsic for any call carrying data, so a client
                // using it as the gas limit gets an out-of-gas failure.
                let invalid = || RpcError::invalid_params(MSG_INVALID_PARAMS);
                let mut input = Mode13GasInput::from_calldata(&data, is_create);
                input.access_addresses = access_addresses;
                input.access_slots = access_slots;
                if let Some(authorizations) = obj
                    .get_field("authorizationList")
                    .filter(|value| !matches!(value, JsonVal::Null))
                {
                    let JsonVal::Array(items) = authorizations else {
                        return Err(invalid());
                    };
                    input.auth_items = items.len() as u64;
                }
                let breakdown = compute_mode13_gas(input).ok_or_else(|| {
                    RpcError::new(JSONRPC_INTERNAL_ERROR, MSG_INTERNAL_ERROR)
                })?;
                let base = breakdown.initial.max(breakdown.floor);
                let cap = if obj
                    .get_field("from")
                    .and_then(parse_address_val)
                    .is_some_and(|a| self.backend.big_block_users.contains(&a))
                {
                    BIG_BLOCK_GAS_LIMIT
                } else {
                    SMALL_BLOCK_GAS_LIMIT
                };
                Ok(format!(r#""{:#x}""#, base.min(cap)))
            })()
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
        let logs = self.get_logs_with_clock(filter, Instant::now)?;
        let mut out = String::from("[");
        for (i, log) in logs.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push_str(&format_log_json(log));
        }
        out.push(']');
        Ok(out)
    }

    /// Execute the decoded filter with a caller-supplied monotonic clock. The
    /// permit's timeout applies to the entire scan, measured after acquisition.
    pub fn get_logs_with_clock(
        &mut self,
        filter: &JsonVal,
        now: impl FnMut() -> Instant,
    ) -> Result<Vec<RpcLog>, RpcError> {
        let backend = &self.backend;
        let query = admit_log_filter(filter, backend.latest_block_number(), |hash| {
            backend.hash_to_number.get(hash).copied()
        })?;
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
        let timeout = permit.then(|| self.limiter.timeout_secs(LimiterSelector::FilterLogs));
        let scanned = scan_logs(&self.backend, filter, &query, timeout, now);
        if permit {
            self.limiter.release(LimiterSelector::FilterLogs);
        }
        scanned
    }

    // #115 admits only zero ommers (0x41d5f1b), serialized before transactions (0x299e332).
    fn format_block_json(&self, b: &RpcBlock, full_txs: bool) -> String {
        let txs_json = if full_txs {
            let mut s = String::from("[");
            for (index, h) in b.tx_hashes.iter().enumerate() {
                if let Some(tx) = self.backend.transactions.get(h) {
                    if s.len() > 1 {
                        s.push(',');
                    }
                    // Locator from the containing block, like the
                    // eth_getBlockReceipts mapper and system-tx projection:
                    // a stored row's own blockHash/blockNumber/tx_index can
                    // be stale after the block at that height is replaced.
                    s.push_str(&format_tx_at(
                        tx,
                        &b.hash,
                        b.number,
                        index as u64,
                        Some(b.base_fee_per_gas),
                    ));
                }
            }
            s.push(']');
            s
        } else {
            format_hash_array(&b.tx_hashes)
        };
        // #115 0x22dba85 writes header +0x100 even for an all-zero bloom.
        // Older fixtures without an archived header retain the contributing logs.
        let bloom = self.backend.header_blooms.get(&b.hash).copied().unwrap_or_else(|| {
            accrue_bloom(
                b.tx_hashes
                    .iter()
                    .filter_map(|hash| self.backend.receipts.get(hash))
                    .flat_map(|receipt| &receipt.logs),
            )
        });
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
        // The constant header fields of the #115 block object
        // (`block_view::BlockHeader::block_json`, the serializer the hl-node
        // block replies use): a zero beneficiary and state root, zero
        // difficulty, no extra data, a zero mix hash and nonce, the empty
        // withdrawals root, a zero parent beacon root and no withdrawals.
        // Omitting them here made `eth_getBlockByNumber`/`ByHash` through
        // this server disagree with the hl-node reply for the same block,
        // and strict Ethereum JSON-RPC clients reject a block object
        // without `miner`/`stateRoot`/`difficulty`/`extraData`/`mixHash`/
        // `nonce`. Quantities stay minimal hex; fixed data stays full width.
        format!(
            r#"{{"hash":"{}","parentHash":"{}","miner":"{}","stateRoot":"{}","logsBloom":"{}","difficulty":"0x0","number":"{:#x}","gasLimit":"{:#x}","gasUsed":"{:#x}","timestamp":"{:#x}","extraData":"0x","mixHash":"{}","nonce":"{}","baseFeePerGas":"{:#x}","withdrawalsRoot":"{}"{blob_gas}{excess},"parentBeaconBlockRoot":"{}","uncles":[],"transactions":{},"withdrawals":[]}}"#,
            encode_0x_bytes(&b.hash),
            encode_0x_bytes(&b.parent_hash),
            encode_0x_bytes(&[0u8; 20]),
            encode_0x_bytes(&[0u8; 32]),
            encode_0x_bytes(&bloom),
            b.number,
            b.gas_limit,
            b.gas_used,
            b.timestamp,
            encode_0x_bytes(&[0u8; 32]),
            encode_0x_bytes(&[0u8; 8]),
            b.base_fee_per_gas,
            encode_0x_bytes(&crate::block_view::EMPTY_ROOT),
            encode_0x_bytes(&[0u8; 32]),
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
/// A legacy / EIP-2930 record supplies `gas_price` as the zero-prefix cap, so its reward
/// is `gas_price - base_fee` (saturating). A dynamic-fee record (tags 2-4) instead carries
/// its caps in `dynamic_fee` -- `gas_price` is the legacy field `format_tx_at` and
/// `receipt_price` ignore for such rows -- so it is supplied as a prefix-2 row: the reward
/// is `min(max_priority_fee_per_gas, max_fee_per_gas - base_fee)` (saturating). Receipts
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
        .map(|tx| match tx.dynamic_fee {
            None => RewardTxFields {
                zero_cap: tx.gas_price,
                ..RewardTxFields::default()
            },
            Some(fee) => RewardTxFields {
                prefix: 2,
                other_cap: fee.max_fee_per_gas,
                priority_cap: fee.max_priority_fee_per_gas,
                ..RewardTxFields::default()
            },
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
    // #115 0x2a26d40 selects a transaction and receipt at the saved index, returns
    // absence if either is missing, and reads the selected transaction's hash at
    // 0x2a27a69. Both receipt paths get the block hash from the block record.
    fn receipt_at(&self, block: &RpcBlock, height: u64, index: u64) -> Result<Option<String>, RpcError> {
        let Some(&tx_hash) = usize::try_from(index).ok().and_then(|i| block.tx_hashes.get(i)) else {
            return Ok(None);
        };
        let Some(row) = self.receipts.get(&tx_hash) else {
            return Ok(None);
        };
        self.receipt_reply(&RpcReceipt {
            tx_hash,
            block_hash: block.hash,
            block_number: height,
            tx_index: index,
            ..row.clone()
        })
    }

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
    accrue_bloom(logs)
}

fn accrue_bloom<'a>(logs: impl IntoIterator<Item = &'a RpcLog>) -> [u8; 256] {
    let mut bloom = [0u8; 256];
    for log in logs {
        for item in std::iter::once(&log.address[..]).chain(log.topics.iter().map(|t| &t[..])) {
            for (byte, mask) in bloom_bits(item) {
                bloom[byte] |= mask;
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
/// (`0x299ddf7`), `from`, `to` (`null` for a creation) and `contractAddress` (`null` unless a
/// creation). `blobGasPrice` never appears: the assembler passes a zeroed blob-price `Option`,
/// so the stored value is always `None` on #115 and the writer skips the key at `0x299de29`;
/// a stored row carrying `Some(..)` must not resurrect it.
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
    // #115 0x299ddf7 skips blobGasUsed for None. blobGasPrice is never emitted (see above),
    // whatever the stored receipt row carries.
    let blob_used = blob_gas_used
        .map(|used| format!(r#","blobGasUsed":"{used:#x}""#))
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
        r#"{{"type":"{:#x}","status":"{:#x}","cumulativeGasUsed":"{:#x}","logs":{},"logsBloom":"{}","transactionHash":"{}","transactionIndex":"{:#x}","blockHash":"{}","blockNumber":"{:#x}","gasUsed":"{:#x}","effectiveGasPrice":"{:#x}"{blob_used},"from":"{}","to":{to},"contractAddress":{contract}}}"#,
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

fn bloom_bits(item: &[u8]) -> [(usize, u8); 3] {
    let hash = keccak256(item);
    [0, 2, 4].map(|i| {
        let bit = (usize::from(hash[i]) << 8 | usize::from(hash[i + 1])) & 0x7ff;
        (255 - bit / 8, 1 << (bit % 8))
    })
}

/// One of the address probes and one probe from each constrained topic
/// position must fit in the header (0x2a2de09..0x2a2e341). A hit still needs
/// exact matching. See RE-011-node115-i3922-a for the sparse representation.
struct LogBloomFilter([Vec<[(usize, u8); 3]>; 5]);

impl LogBloomFilter {
    fn new(query: &LogAdmission) -> Self {
        Self(std::array::from_fn(|index| {
            if index == 0 {
                query.addresses.iter().map(|a| bloom_bits(a)).collect()
            } else {
                query.topics[index - 1].iter().map(|t| bloom_bits(t)).collect()
            }
        }))
    }

    fn matches(&self, bloom: &[u8; 256]) -> bool {
        self.0.iter().all(|group| {
            group.is_empty()
                || group.iter().any(|probe| {
                    probe.iter().all(|&(byte, mask)| bloom[byte] & mask != 0)
                })
        })
    }
}

/// The #115 log scan (`0x2a2cb70` from `0x2a2d637`, RE-011-i3922-get-logs-scan): blocks are
/// read in inclusive chunks of `LOG_SCAN_CHUNK` from `from_block` (`step_by(5)` at
/// `0x2a2d743`, end `start + 4` at `0x2a2dbb5`) and a chunk with a missing block fails as
/// `invalid block range` (the archive read `0x2a0acc0` compares the row count). Per block the
/// collector `0x16bffa0` skips a block whose hash differs from a `blockHash` filter and every
/// block when `toBlock` is `earliest`; logs keep block, receipt and log order. The
/// response budget (`LOG_RESPONSE_BUDGET`, `0x2a2d67e`) is charged per matching log.
/// The caller has already acquired any required permit (0x2a2d528).
fn scan_logs(
    backend: &InMemoryEvmRpcBackend,
    filter: &JsonVal,
    query: &LogAdmission,
    timeout: Option<f64>,
    mut now: impl FnMut() -> Instant,
) -> Result<Vec<RpcLog>, RpcError> {
    let start = now();
    let probes = LogBloomFilter::new(query);
    let (from_block, to_block) = (query.from_block, query.to_block);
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
            // 0x2a2dada..0x2a2dbac and 0x2a2e603..0x2a2e62e: compare
            // seconds as f64 before the archive read, including the first one.
            if let Some(seconds) = timeout {
                if now().saturating_duration_since(start).as_secs_f64() >= seconds {
                    // 0x15ed960 also converts a negative budget to zero.
                    let duration = Duration::try_from_secs_f64(seconds).unwrap_or_default();
                    return Err(RpcError::server(format!(
                        "execution aborted (timeout = {duration:?})"
                    )));
                }
            }
            let end = number.saturating_add(LOG_SCAN_CHUNK - 1).min(to_block);
            let stored = backend.blocks_by_number.range(number..=end).count() as u64;
            if stored != end - number + 1 {
                // 0x2a0b0ec: a short archive read returns tag 9, converted like a reversed range.
                return Err(invalid_block_range());
            }
        }
        let header = &backend.blocks_by_number[&number];
        let header_hash = header.hash;
        let skip = to_earliest || block_hash.is_some_and(|hash| hash != header_hash)
            || backend.header_blooms.get(&header_hash).is_some_and(|b| !probes.matches(b));
        while let Some(log) = pending.next_if(|log| log.block_number == number) {
            if skip || !log_matches(&query.addresses, &query.topics, &log.address, &log.topics) {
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
            // 0x16c01cd..0x16c0212: the block's transaction array can be
            // shorter than its receipts. Such a receipt still contributes logs.
            out.push(RpcLog {
                block_hash: header_hash,
                block_timestamp: Some(header.timestamp),
                tx_hash: header.tx_hashes.get(log.tx_index as usize).copied(),
                removed: false,
                ..log.clone()
            });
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
    let JsonVal::Object(fields) = filter else {
        return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
    };
    // The #115 filter visitor `0x26e6df0` knows five members. A repeated one is a
    // `duplicate field` error (`0x26e9319`, `0x26e93b9`, `0x26e9426`, `0x26e952a`,
    // `0x26e9597`) and any other name is an `unknown field` error (`0x26e7d4e`).
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (name, _) in fields {
        let known = matches!(
            name.as_str(),
            "fromBlock" | "toBlock" | "address" | "topics" | "blockHash"
        );
        if !known || !seen.insert(name.as_str()) {
            return Err(RpcError::invalid_params(MSG_INVALID_PARAMS));
        }
    }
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
                // The #115 filter visitor `0x26e6df0` reads `address` as
                // `ValueOrArray<Option<Address>>`: a `null` entry is a
                // wildcard, so an array containing one is the empty set
                // (alloy `FilterSet` conversion). Non-null entries are
                // still decoded, so a malformed one stays invalid params.
                let mut wildcard = false;
                for item in arr {
                    if matches!(item, JsonVal::Null) {
                        wildcard = true;
                        continue;
                    }
                    // Set entries are `Address` values, so the 20-byte
                    // array form resolves here too, not only the hex
                    // string (the fixed-bytes reader the state-override
                    // fields already take).
                    let addr = match item {
                        JsonVal::Str(s) => parse_address_str(s),
                        JsonVal::Array(bytes) if bytes.len() == 20 => bytes
                            .iter()
                            .map(hash_byte)
                            .collect::<Option<Vec<u8>>>()
                            .and_then(|v| v.try_into().ok()),
                        _ => None,
                    };
                    addrs.insert(
                        addr.ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))?,
                    );
                }
                if wildcard {
                    addrs.clear();
                }
            }
            JsonVal::Null => {}
            _ => return Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
        }
    }
    let mut topic_filters: [BTreeSet<[u8; 32]>; 4] = Default::default();
    // A null `topics` is absent, like a null `address`/bound/`blockHash` above and below.
    if let Some(topics_v) = filter.get_field("topics").filter(|v| !matches!(v, JsonVal::Null)) {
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
                    // Each position is a `ValueOrArray<Option<B256>>` in
                    // the #115 filter visitor `0x26e6df0`: a `null` entry
                    // makes the whole position a wildcard (empty set),
                    // while non-null entries are still decoded.
                    let mut wildcard = false;
                    for item in sub {
                        if matches!(item, JsonVal::Null) {
                            wildcard = true;
                            continue;
                        }
                        // Set entries are `B256` values read through
                        // 0x298e150, so the 32-byte array form resolves
                        // here too, not only the hex string.
                        topic_filters[pos].insert(parse_single_hash_param(Some(item))?);
                    }
                    if wildcard {
                        topic_filters[pos].clear();
                    }
                }
                _ => return Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
            }
        }
    }
    // The block option is decoded with the filter, before any limit is checked.
    let bounds = log_filter_bounds(filter)?;
    admit_log_query(addrs, topic_filters, bounds, head, block_by_hash)
}

/// `admit_log_filter` from the point where the filter is decoded.
pub fn admit_log_query(
    addresses: BTreeSet<[u8; 20]>,
    topics: [BTreeSet<[u8; 32]>; 4],
    bounds: LogBounds,
    head: u64,
    block_by_hash: impl Fn(&[u8; 32]) -> Option<u64>,
) -> Result<LogAdmission, RpcError> {
    let topic_counts = topics.each_ref().map(BTreeSet::len);
    if !validate_log_filter_limits(addresses.len(), topic_counts) {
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
        addresses,
        topics,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogBounds {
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
        // The filter hash is the same B256 the single-hash and BlockId
        // readers take through 0x298e150, so the 32-byte array form
        // resolves here too, not only the hex string.
        Some(value @ (JsonVal::Str(_) | JsonVal::Array(_))) => {
            parse_single_hash_param(Some(value)).map(LogBounds::Hash)
        }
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

/// The text of a transaction index, as #115's alloy `Index` decoder
/// `0x26e6440` reads it: hex after the two bytes `0x` (`0x26e65fe`), decimal
/// without them. Both arms are Rust's integer parsers, so one leading `+` and
/// any number of leading zeros are accepted and only a value past `u64` is too
/// long. `0X1` has no `0x` prefix and is not a decimal number either.
fn parse_index_text(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(digits) => u64::from_str_radix(digits, 16).ok(),
        None => s.parse().ok(),
    }
}

fn parse_address_str(s: &str) -> Option<[u8; 20]> {
    let bytes = decode_raw_tx_hex(s.as_bytes()).ok()?;
    bytes.try_into().ok()
}

/// #115 Address::deserialize (0x298d2f0): exact 20-byte hex string (optional 0x,
/// via const_hex 0x167a9c0) or 20-byte JSON array (0x2694df0).
fn parse_address_val(value: &JsonVal) -> Option<[u8; 20]> {
    match value {
        JsonVal::Str(s) => parse_address_str(s),
        JsonVal::Array(items) if items.len() == 20 => items
            .iter()
            .map(hash_byte)
            .collect::<Option<Vec<u8>>>()
            .and_then(|v| v.try_into().ok()),
        _ => None,
    }
}

fn parse_address_param(val: Option<&JsonVal>) -> Result<[u8; 20], RpcError> {
    // The account/storage/usingBigBlocks address is the same #115
    // Address::deserialize (0x298d2f0) as the call-request `from`/`to`:
    // the 20-byte array form is accepted, not only the hex string
    // (research/work-items/RE-011-balance-read-115,
    // RE-011-i3922-using-big-blocks).
    val.and_then(parse_address_val)
        .ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))
}

fn parse_hash32_str(s: &str) -> Option<[u8; 32]> {
    let bytes = decode_raw_tx_hex(s.as_bytes()).ok()?;
    bytes.try_into().ok()
}

/// Decode an `Option<BlockId>` argument without resolving it. #115 decodes the block of
/// `eth_getBalance`, `eth_getCode`, `eth_getTransactionCount`, `eth_getStorageAt`, `eth_call` and
/// `eth_estimateGas` and then ignores it, so a malformed value is invalid params and any well-formed
/// one is accepted, whether or not the block is known (RE-012-i11361-simulation-context).
/// The BlockId visitor reads `requireCanonical` as a plain bool (`0x26e372e` -> `0x1e3e5e0`).
fn decode_block_id(value: &JsonVal) -> Result<(), RpcError> {
    let valid = match value {
        JsonVal::Null => true,
        JsonVal::Str(text) => parse_block_id_text(text).is_ok(),
        JsonVal::Object(fields) => match fields.as_slice() {
            [(name, JsonVal::Str(text))] if name == "blockNumber" => parse_number_text(text).is_ok(),
            _ => {
                let canonical = value.get_field("requireCanonical");
                // 0x26e3776 reads this hash through 0x298e150, the single-hash
                // reader, so the 32-byte array form is accepted here too, not
                // only the hex string (as in eth_getBlockReceipts above).
                let hash = value.get_field("blockHash");
                fields.len() == 1 + usize::from(canonical.is_some())
                    && matches!(canonical, None | Some(JsonVal::Bool(_)))
                    && hash.is_some_and(|hash| parse_single_hash_param(Some(hash)).is_ok())
            }
        },
        _ => false,
    };
    valid.then_some(()).ok_or_else(|| RpcError::invalid_params(MSG_INVALID_PARAMS))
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
    second_prefix: &'a [u8],
}

impl<'a> ParamsSource<'a> {
    // 0x2d04779 / 0x2d05b0e collapse only the exact empty array. With
    // intervening whitespace the first decoder reaches the closing bracket.
    fn missing_block_selector(&self) -> RpcError {
        match self.raw.strip_prefix(b"[") {
            Some(rest) if rest != b"]" => RpcError::invalid_params_at("expected value", rest),
            _ => RpcError::no_more_params(),
        }
    }

    // Both polls call the required bool reader 0x2d0fff0 after the selector
    // succeeds. Only a positional read starts a new stream following a comma.
    fn block_full(&self, value: Option<&JsonVal>) -> Result<bool, RpcError> {
        let mut consumed = self.second_prefix;
        let kind = match value.ok_or_else(RpcError::no_more_params)? {
            JsonVal::Bool(full) => return Ok(*full),
            _ if consumed.is_empty() => return Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
            JsonVal::Null => "null".to_owned(),
            JsonVal::Str(s) => format!("string {s:?}"),
            JsonVal::Number(n) if forward_integer(n) => format!("integer `{n}`"),
            JsonVal::Number(_) => return Err(RpcError::invalid_params(MSG_INVALID_PARAMS)),
            v @ (JsonVal::Array(_) | JsonVal::Object(_)) => {
                // Collection types are rejected before the opening delimiter.
                consumed = &consumed[..consumed.len() - consumed.trim_ascii_start().len()];
                if matches!(v, JsonVal::Array(_)) {
                    "sequence"
                } else {
                    "map"
                }
                .to_owned()
            }
        };
        Err(RpcError::invalid_params_at(
            &format!("invalid type: {kind}, expected a boolean"),
            consumed,
        ))
    }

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
            let start = self.pos;
            items.push(self.parse_val(false)?);
            if is_params && items.len() == 1 {
                let source = self.params_source.last_mut().ok_or(())?;
                source.argument_prefix = &self.bytes[argument_base..self.pos];
                source.argument_start = first_start - argument_base;
            } else if is_params && items.len() == 2 {
                self.params_source.last_mut().ok_or(())?.second_prefix =
                    &self.bytes[start..self.pos];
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

#[cfg(test)]
mod zero_arg_named_params_tests {
    use super::*;

    #[test]
    fn zero_arg_methods_ignore_named_params() {
        let mut server = EvmRpcServer::new(
            InMemoryEvmRpcBackend::new(ChainName::Mainnet),
            ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
        );
        for (id, method, result) in [
            (1, "eth_blockNumber", r#""0x0""#),
            (2, "eth_chainId", r#""0x3e7""#),
            (3, "net_version", r#""999""#),
            (4, "web3_clientVersion", r#""hyperliquid evm Mainnet""#),
            (5, "eth_syncing", "false"),
            (6, "eth_gasPrice", r#""0x5f5e100""#),
            (7, "eth_bigBlockGasPrice", r#""0x5f5e100""#),
            (8, "eth_maxPriorityFeePerGas", r#""0x0""#),
        ] {
            let request = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{}}}}"#
            );
            let (status, body) = server.handle_http_body(request.as_bytes());
            assert_eq!(status, 200, "{method}");
            assert_eq!(
                body,
                format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#),
                "{method}"
            );
        }

        // The params are never read, so their contents do not matter.
        let (status, body) = server.handle_http_body(
            br#"{"jsonrpc":"2.0","id":9,"method":"eth_blockNumber","params":{"number":"0x1"}}"#,
        );
        assert_eq!(status, 200);
        assert_eq!(
            body,
            r#"{"jsonrpc":"2.0","id":9,"result":"0x0"}"#
        );
    }
}
