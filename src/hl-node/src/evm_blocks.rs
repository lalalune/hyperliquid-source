//! Canonical persistence and lookup index for executed HyperEVM blocks,
//! transactions, receipts, and logs in `hl-node`.
//!
//! Populated whenever `NodeEngine::build_{small,big}_evm_block_and_apply_l1_effects`
//! commits a real HyperEVM block via `src/evm`, persisted canonically in
//! `evm_blocks.bin` beside `checkpoint.bin` and `ledgers.bin` (committed into
//! `abci_state_root` when non-empty so checkpoints without executed EVM blocks
//! keep identical state roots), and read by `/evm` JSON-RPC handlers through
//! `src/evm-rpc` encoders and scanners.

use std::collections::{BTreeMap, BTreeSet};

use evm::interpreter::ExitKind;
use evm::{BlockOutput, ExecutorConfig, Transaction, TxKind, U256, keccak256};
use evm_rpc::fee_history_block::{HeaderFeeFields, RewardTxFields};
use evm_rpc::gas_price::ParentGas;
use evm_rpc::{
    DynamicFee, InMemoryEvmRpcBackend, RpcBlock, RpcLog, RpcReceipt, RpcTransaction, logs_bloom,
};
use global_constants::ChainName;

use crate::ledgers::{put, take};

const TX_HASH_DOMAIN: &[u8] = b"hl-node-evm-tx-v1";
const BLOCK_HASH_DOMAIN: &[u8] = b"hl-node-evm-block-v1";

/// One emitted EVM log stored inside a transaction receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredEvmLog {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// One executed EVM transaction stored in block order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredEvmTx {
    pub hash: [u8; 32],
    pub from: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub value: u128,
    pub gas: u64,
    /// Legacy / EIP-2930 gas price, or effective gas price for EIP-1559.
    pub gas_price: u128,
    pub nonce: u64,
    pub input: Vec<u8>,
    /// EIP-1559 fee caps when `tx_type == 2`; `None` for legacy (`0`) and EIP-2930 (`1`).
    pub dynamic_fee: Option<DynamicFee>,
    /// Receipt/envelope transaction type (`0` legacy, `1` EIP-2930, `2` EIP-1559).
    pub tx_type: u8,
}

impl StoredEvmTx {
    pub fn to_rpc(&self, block_hash: [u8; 32], block_number: u64, tx_index: u64) -> RpcTransaction {
        RpcTransaction {
            hash: self.hash,
            block_hash,
            block_number,
            tx_index,
            from: self.from,
            to: self.to,
            value: self.value,
            gas: self.gas,
            gas_price: self.gas_price,
            nonce: self.nonce,
            input: self.input.clone(),
            dynamic_fee: self.dynamic_fee,
            blob_count: None,
        }
    }

    /// Fee fields for `#115` `eth_feeHistory` reward calculation (`0x2355610` / `0x2a20d80`).
    pub fn reward_fields(&self) -> RewardTxFields {
        match (self.tx_type, self.dynamic_fee) {
            (2, Some(fee)) => RewardTxFields {
                prefix: 2,
                zero_cap: 0,
                other_cap: fee.max_fee_per_gas,
                priority_cap: fee.max_priority_fee_per_gas,
            },
            (1, _) => RewardTxFields {
                prefix: 1,
                zero_cap: 0,
                other_cap: self.gas_price,
                priority_cap: 0,
            },
            _ => RewardTxFields {
                prefix: 0,
                zero_cap: self.gas_price,
                other_cap: 0,
                priority_cap: 0,
            },
        }
    }
}

/// One executed EVM transaction receipt stored in block order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredEvmReceipt {
    pub status: u8,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: Vec<StoredEvmLog>,
}

/// Complete executed HyperEVM block record (header, transactions, receipts, and logs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredEvmBlock {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub timestamp: u64,
    pub is_big_block: bool,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub base_fee_per_gas: u64,
    pub transactions: Vec<StoredEvmTx>,
    pub receipts: Vec<StoredEvmReceipt>,
    /// System transactions recorded for this block (`#115` `0x232dff0`), kept separate
    /// from ordinary transaction lookup (`tx_index`) matching `evm_rpc::RpcBlock`.
    pub system_transactions: Vec<StoredEvmTx>,
}

impl StoredEvmBlock {
    /// Build a persisted HyperEVM block record from the committed execution output.
    /// Build a persisted `StoredEvmBlock` from a live `evm::execute_block` result,
    /// deterministically deriving tx hashes whenever `tx.hash == [0; 32]` or a caller
    /// reuses a tx hash within the block.
    #[allow(clippy::too_many_arguments)]
    pub fn from_execution(
        number: u64,
        parent_hash: [u8; 32],
        timestamp: u64,
        is_big_block: bool,
        gas_limit: u64,
        base_fee_per_gas: u64,
        cfg: &ExecutorConfig,
        input_txs: &[Transaction],
        output: &BlockOutput,
    ) -> Self {
        Self::from_execution_checked(
            number,
            parent_hash,
            timestamp,
            is_big_block,
            gas_limit,
            base_fee_per_gas,
            cfg,
            input_txs,
            output,
            |_| false,
            |_| false,
        )
    }

    /// Build a persisted `StoredEvmBlock` while deduplicating any caller-provided `tx.hash`
    /// or derived `block.hash` against hashes already stored at other heights.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_execution_checked(
        number: u64,
        parent_hash: [u8; 32],
        timestamp: u64,
        is_big_block: bool,
        gas_limit: u64,
        base_fee_per_gas: u64,
        cfg: &ExecutorConfig,
        input_txs: &[Transaction],
        output: &BlockOutput,
        tx_hash_conflict: impl Fn(&[u8; 32]) -> bool,
        block_hash_conflict: impl Fn(&[u8; 32]) -> bool,
    ) -> Self {
        let base_fee_u256 = U256::from_u64(base_fee_per_gas);
        let mut transactions = Vec::with_capacity(output.receipts.len());
        let mut receipts = Vec::with_capacity(output.receipts.len());
        let mut bloom_logs = Vec::new();
        let mut seen_tx_hashes = BTreeSet::new();

        for (block_tx_idx, (input_idx, receipt)) in output.receipts.iter().enumerate() {
            let tx = &input_txs[*input_idx];
            let hash = if tx.hash != [0u8; 32]
                && !seen_tx_hashes.contains(&tx.hash)
                && !tx_hash_conflict(&tx.hash)
            {
                tx.hash
            } else {
                let mut salt = 0u64;
                loop {
                    let derived = derive_tx_hash(number, block_tx_idx as u64, salt, tx);
                    if !seen_tx_hashes.contains(&derived) && !tx_hash_conflict(&derived) {
                        break derived;
                    }
                    salt = salt.wrapping_add(1);
                }
            };
            seen_tx_hashes.insert(hash);
            let to = match tx.kind {
                TxKind::Call(addr) => Some(addr),
                TxKind::Create => None,
            };
            let max_fee = tx.max_fee_per_gas.to_u128().unwrap_or(u128::MAX);
            let max_priority = tx.max_priority_fee_per_gas.to_u128().unwrap_or(u128::MAX);
            let effective_price = core::cmp::min(
                tx.max_fee_per_gas,
                base_fee_u256
                    .checked_add(tx.max_priority_fee_per_gas)
                    .unwrap_or(U256::MAX),
            )
            .to_u128()
            .unwrap_or(u128::MAX);

            let (tx_type, dynamic_fee, gas_price) = if tx.max_priority_fee_per_gas != tx.max_fee_per_gas {
                (
                    2u8,
                    Some(DynamicFee {
                        max_fee_per_gas: max_fee,
                        max_priority_fee_per_gas: max_priority,
                    }),
                    effective_price,
                )
            } else if !tx.access_list.is_empty() {
                (1u8, None, max_fee)
            } else {
                (0u8, None, max_fee)
            };

            transactions.push(StoredEvmTx {
                hash,
                from: tx.caller,
                to,
                value: tx.value.to_u128().unwrap_or(u128::MAX),
                gas: tx.gas_limit,
                gas_price,
                nonce: tx.nonce,
                input: tx.data.clone(),
                dynamic_fee,
                tx_type,
            });

            let mut stored_logs = Vec::with_capacity(receipt.logs.len());
            for log in &receipt.logs {
                let topics = log.topics.clone();
                bloom_logs.push(RpcLog {
                    block_number: number,
                    block_hash: [0u8; 32],
                    tx_hash: Some(hash),
                    tx_index: block_tx_idx as u64,
                    log_index: bloom_logs.len() as u64,
                    address: log.address,
                    topics: topics.clone(),
                    data: log.data.clone(),
                    block_timestamp: Some(timestamp),
                    removed: false,
                });
                stored_logs.push(StoredEvmLog {
                    address: log.address,
                    topics,
                    data: log.data.clone(),
                });
            }

            receipts.push(StoredEvmReceipt {
                status: u8::from(receipt.exit == ExitKind::Success),
                gas_used: receipt.gas_used,
                cumulative_gas_used: receipt.cumulative_gas_used,
                logs: stored_logs,
            });
        }

        let bloom = logs_bloom(&bloom_logs);
        let mut hash = compute_block_hash(
            cfg,
            number,
            &parent_hash,
            timestamp,
            is_big_block,
            gas_limit,
            output.gas_used,
            base_fee_per_gas,
            &transactions,
            &receipts,
            &bloom,
            0,
        );
        let mut salt = 1u64;
        while block_hash_conflict(&hash) {
            hash = compute_block_hash(
                cfg,
                number,
                &parent_hash,
                timestamp,
                is_big_block,
                gas_limit,
                output.gas_used,
                base_fee_per_gas,
                &transactions,
                &receipts,
                &bloom,
                salt,
            );
            salt = salt.wrapping_add(1);
        }

        Self {
            number,
            hash,
            parent_hash,
            timestamp,
            is_big_block,
            gas_limit,
            gas_used: output.gas_used,
            base_fee_per_gas,
            transactions,
            receipts,
            system_transactions: Vec::new(),
        }
    }

    pub fn fee_fields(&self) -> HeaderFeeFields {
        HeaderFeeFields {
            base_fee_per_gas: Some(self.base_fee_per_gas),
            gas_used: self.gas_used,
            gas_limit: self.gas_limit,
            blob_gas_used: None,
            excess_blob_gas: None,
        }
    }

    pub fn parent_gas(&self) -> ParentGas {
        ParentGas {
            gas_used: self.gas_used,
            gas_limit: self.gas_limit,
            base_fee_per_gas: self.base_fee_per_gas,
        }
    }

    pub fn to_rpc_block(&self) -> RpcBlock {
        RpcBlock {
            number: self.number,
            hash: self.hash,
            parent_hash: self.parent_hash,
            timestamp: self.timestamp,
            is_big_block: self.is_big_block,
            gas_limit: self.gas_limit,
            gas_used: self.gas_used,
            base_fee_per_gas: self.base_fee_per_gas,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: self.transactions.iter().map(|tx| tx.hash).collect(),
            system_transactions: self
                .system_transactions
                .iter()
                .enumerate()
                .map(|(idx, tx)| tx.to_rpc(self.hash, self.number, idx as u64))
                .collect(),
        }
    }

    pub fn rpc_tx(&self, tx_index: usize) -> Option<RpcTransaction> {
        let tx = self.transactions.get(tx_index)?;
        Some(tx.to_rpc(self.hash, self.number, tx_index as u64))
    }

    pub fn rpc_receipt(&self, tx_index: usize) -> Option<RpcReceipt> {
        let tx = self.transactions.get(tx_index)?;
        let receipt = self.receipts.get(tx_index)?;
        let first_log_index: u64 = self.receipts[..tx_index]
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.logs.len() as u64));
        let mut next_log_index = first_log_index;
        let logs = receipt
            .logs
            .iter()
            .map(|log| {
                let log_index = next_log_index;
                next_log_index = next_log_index.saturating_add(1);
                RpcLog {
                    block_number: self.number,
                    block_hash: self.hash,
                    tx_hash: Some(tx.hash),
                    tx_index: tx_index as u64,
                    log_index,
                    address: log.address,
                    topics: log.topics.clone(),
                    data: log.data.clone(),
                    block_timestamp: Some(self.timestamp),
                    removed: false,
                }
            })
            .collect();
        Some(RpcReceipt {
            tx_hash: tx.hash,
            block_hash: self.hash,
            block_number: self.number,
            tx_index: tx_index as u64,
            status: receipt.status,
            gas_used: receipt.gas_used,
            blob_gas_price: None,
            cumulative_gas_used: receipt.cumulative_gas_used,
            logs,
            tx_type: tx.tx_type,
        })
    }

    /// Build a single-block `InMemoryEvmRpcBackend` view so `#115`-verified
    /// `evm_rpc::InMemoryEvmRpcBackend::receipt_reply` can serialize receipts directly.
    pub fn to_single_block_backend(&self, chain: ChainName) -> InMemoryEvmRpcBackend {
        let mut backend = InMemoryEvmRpcBackend::new(chain);
        backend.insert_block(self.to_rpc_block());
        for tx_index in 0..self.transactions.len() {
            if let (Some(tx), Some(receipt)) = (self.rpc_tx(tx_index), self.rpc_receipt(tx_index)) {
                backend.insert_tx_and_receipt(tx, receipt);
            }
        }
        backend
    }
}

/// Indexed store of executed HyperEVM blocks persisted in the sibling `evm_blocks.bin`
/// checkpoint file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EvmBlockStore {
    blocks_by_number: BTreeMap<u64, StoredEvmBlock>,
    hash_to_number: BTreeMap<[u8; 32], u64>,
    tx_index: BTreeMap<[u8; 32], (u64, usize)>,
}

type LogRow = ([u8; 20], Vec<[u8; 32]>, Vec<u8>);
type TxRow = (
    ([u8; 32], ([u8; 20], Option<[u8; 20]>)),
    ((u128, u64), (u128, u64)),
    (Vec<u8>, (Option<(u128, u128)>, u8)),
);
type ReceiptRow = ((u8, u64), (u64, Vec<LogRow>));
type BlockRow = (
    (u64, ([u8; 32], [u8; 32])),
    ((u64, bool), (u64, (u64, u64))),
    (Vec<TxRow>, (Vec<ReceiptRow>, Vec<TxRow>)),
);

impl EvmBlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks_by_number.is_empty()
    }

    pub fn len(&self) -> usize {
        self.blocks_by_number.len()
    }

    pub fn blocks(&self) -> &BTreeMap<u64, StoredEvmBlock> {
        &self.blocks_by_number
    }

    pub fn has_block_hash_outside_block(&self, hash: &[u8; 32], number: u64) -> bool {
        self.hash_to_number
            .get(hash)
            .is_some_and(|&existing| existing != number)
    }

    pub fn has_tx_hash_outside_block(&self, hash: &[u8; 32], number: u64) -> bool {
        self.tx_index
            .get(hash)
            .is_some_and(|&(existing, _)| existing != number)
    }

    /// Insert or replace the executed EVM block at `block.number`, enforcing the exact
    /// structural and uniqueness invariants required by `decode_canonical` before mutating
    /// the store so no un-restorable checkpoint can ever be persisted.
    pub fn insert_block(&mut self, block: StoredEvmBlock) -> Result<(), String> {
        if block.transactions.len() != block.receipts.len() {
            return Err("evm block transaction and receipt counts differ".into());
        }
        if self.has_block_hash_outside_block(&block.hash, block.number) {
            return Err("duplicate evm block hash".into());
        }
        let mut block_tx_hashes = BTreeSet::new();
        for tx in &block.transactions {
            if tx.tx_type > 2 || (tx.tx_type == 2) != tx.dynamic_fee.is_some() {
                return Err("invalid evm transaction type or dynamic fee".into());
            }
            if self.has_tx_hash_outside_block(&tx.hash, block.number)
                || !block_tx_hashes.insert(tx.hash)
            {
                return Err("duplicate evm transaction hash".into());
            }
        }
        for tx in &block.system_transactions {
            if tx.tx_type > 2 || (tx.tx_type == 2) != tx.dynamic_fee.is_some() {
                return Err("invalid evm system transaction type or dynamic fee".into());
            }
        }
        for receipt in &block.receipts {
            if receipt.status > 1 {
                return Err("invalid evm receipt status".into());
            }
            if receipt.logs.iter().any(|log| log.topics.len() > 4) {
                return Err("evm log exceeds 4 topics".into());
            }
        }

        if let Some(old) = self.blocks_by_number.remove(&block.number) {
            if self.hash_to_number.get(&old.hash) == Some(&old.number) {
                self.hash_to_number.remove(&old.hash);
            }
            for tx in &old.transactions {
                if self.tx_index.get(&tx.hash).is_some_and(|&(num, _)| num == old.number) {
                    self.tx_index.remove(&tx.hash);
                }
            }
        }
        let number = block.number;
        self.hash_to_number.insert(block.hash, number);
        for (idx, tx) in block.transactions.iter().enumerate() {
            self.tx_index.insert(tx.hash, (number, idx));
        }
        self.blocks_by_number.insert(number, block);
        Ok(())
    }

    /// Attach or replace system transactions for an already-stored executed EVM block,
    /// validating wire invariants while keeping them separate from `tx_index`.
    pub fn set_system_transactions(
        &mut self,
        number: u64,
        system_transactions: Vec<StoredEvmTx>,
    ) -> Result<(), String> {
        for tx in &system_transactions {
            if tx.tx_type > 2 || (tx.tx_type == 2) != tx.dynamic_fee.is_some() {
                return Err("invalid evm system transaction type or dynamic fee".into());
            }
        }
        let Some(block) = self.blocks_by_number.get_mut(&number) else {
            return Err(format!("invalid block height: {number}"));
        };
        block.system_transactions = system_transactions;
        Ok(())
    }

    pub fn block_by_number(&self, number: u64) -> Option<&StoredEvmBlock> {
        self.blocks_by_number.get(&number)
    }

    pub fn block_number_by_hash(&self, hash: &[u8; 32]) -> Option<u64> {
        self.hash_to_number.get(hash).copied()
    }

    pub fn block_by_hash(&self, hash: &[u8; 32]) -> Option<&StoredEvmBlock> {
        let number = self.hash_to_number.get(hash)?;
        self.blocks_by_number.get(number)
    }

    pub fn tx_by_hash(&self, hash: &[u8; 32]) -> Option<(&StoredEvmBlock, usize, &StoredEvmTx)> {
        let &(number, idx) = self.tx_index.get(hash)?;
        let block = self.blocks_by_number.get(&number)?;
        let tx = block.transactions.get(idx)?;
        Some((block, idx, tx))
    }

    pub fn receipt_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> Option<(&StoredEvmBlock, usize, &StoredEvmReceipt)> {
        let &(number, idx) = self.tx_index.get(hash)?;
        let block = self.blocks_by_number.get(&number)?;
        let receipt = block.receipts.get(idx)?;
        Some((block, idx, receipt))
    }

    pub fn latest_parent_gas(&self, is_big_block: bool) -> Option<ParentGas> {
        self.blocks_by_number
            .values()
            .rev()
            .find(|block| block.is_big_block == is_big_block)
            .map(StoredEvmBlock::parent_gas)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        if self.blocks_by_number.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let encode_tx = |tx: &StoredEvmTx| -> TxRow {
            (
                (tx.hash, (tx.from, tx.to)),
                ((tx.value, tx.gas), (tx.gas_price, tx.nonce)),
                (
                    tx.input.clone(),
                    (
                        tx.dynamic_fee.map(|d| (d.max_fee_per_gas, d.max_priority_fee_per_gas)),
                        tx.tx_type,
                    ),
                ),
            )
        };
        let rows: Vec<BlockRow> = self
            .blocks_by_number
            .values()
            .map(|b| {
                let txs = b.transactions.iter().map(encode_tx).collect();
                let receipts = b
                    .receipts
                    .iter()
                    .map(|r| {
                        let logs = r
                            .logs
                            .iter()
                            .map(|l| (l.address, l.topics.clone(), l.data.clone()))
                            .collect();
                        ((r.status, r.gas_used), (r.cumulative_gas_used, logs))
                    })
                    .collect();
                let sys_txs = b.system_transactions.iter().map(encode_tx).collect();
                (
                    (b.number, (b.hash, b.parent_hash)),
                    ((b.timestamp, b.is_big_block), (b.gas_limit, (b.gas_used, b.base_fee_per_gas))),
                    (txs, (receipts, sys_txs)),
                )
            })
            .collect();
        put(&mut out, rows);
        out
    }

    pub(crate) fn decode_canonical(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::new());
        }
        let mut input = bytes;
        let store = Self::decode(&mut input)?;
        if !input.is_empty() || store.encode() != bytes {
            return Err("evm_blocks encoding is not canonical".into());
        }
        Ok(store)
    }

    fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let rows = take::<Vec<BlockRow>>(input)?;
        let mut store = Self::new();
        for (
            (number, (hash, parent_hash)),
            ((timestamp, is_big_block), (gas_limit, (gas_used, base_fee_per_gas))),
            (tx_rows, (receipt_rows, sys_tx_rows)),
        ) in rows
        {
            if tx_rows.len() != receipt_rows.len() {
                return Err("evm block transaction and receipt counts differ".into());
            }
            if store.blocks_by_number.contains_key(&number) {
                return Err("duplicate evm block number".into());
            }
            if store.hash_to_number.contains_key(&hash) {
                return Err("duplicate evm block hash".into());
            }
            let mut transactions = Vec::with_capacity(tx_rows.len());
            let mut block_tx_hashes = BTreeSet::new();
            for (
                (tx_hash, (from, to)),
                ((value, gas), (gas_price, nonce)),
                (tx_input, (dynamic_fee, tx_type)),
            ) in tx_rows
            {
                if tx_type > 2 || (tx_type == 2) != dynamic_fee.is_some() {
                    return Err("invalid evm transaction type or dynamic fee".into());
                }
                if store.tx_index.contains_key(&tx_hash) || !block_tx_hashes.insert(tx_hash) {
                    return Err("duplicate evm transaction hash".into());
                }
                transactions.push(StoredEvmTx {
                    hash: tx_hash,
                    from,
                    to,
                    value,
                    gas,
                    gas_price,
                    nonce,
                    input: tx_input,
                    dynamic_fee: dynamic_fee.map(|(max_fee_per_gas, max_priority_fee_per_gas)| {
                        DynamicFee {
                            max_fee_per_gas,
                            max_priority_fee_per_gas,
                        }
                    }),
                    tx_type,
                });
            }
            let mut receipts = Vec::with_capacity(receipt_rows.len());
            for ((status, r_gas_used), (cumulative_gas_used, log_rows)) in receipt_rows {
                if status > 1 {
                    return Err("invalid evm receipt status".into());
                }
                let mut logs = Vec::with_capacity(log_rows.len());
                for (address, topics, data) in log_rows {
                    if topics.len() > 4 {
                        return Err("evm log exceeds 4 topics".into());
                    }
                    logs.push(StoredEvmLog { address, topics, data });
                }
                receipts.push(StoredEvmReceipt {
                    status,
                    gas_used: r_gas_used,
                    cumulative_gas_used,
                    logs,
                });
            }
            let mut system_transactions = Vec::with_capacity(sys_tx_rows.len());
            for (
                (tx_hash, (from, to)),
                ((value, gas), (gas_price, nonce)),
                (tx_input, (dynamic_fee, tx_type)),
            ) in sys_tx_rows
            {
                if tx_type > 2 || (tx_type == 2) != dynamic_fee.is_some() {
                    return Err("invalid evm system transaction type or dynamic fee".into());
                }
                system_transactions.push(StoredEvmTx {
                    hash: tx_hash,
                    from,
                    to,
                    value,
                    gas,
                    gas_price,
                    nonce,
                    input: tx_input,
                    dynamic_fee: dynamic_fee.map(|(max_fee_per_gas, max_priority_fee_per_gas)| {
                        DynamicFee {
                            max_fee_per_gas,
                            max_priority_fee_per_gas,
                        }
                    }),
                    tx_type,
                });
            }
            store.insert_block(StoredEvmBlock {
                number,
                hash,
                parent_hash,
                timestamp,
                is_big_block,
                gas_limit,
                gas_used,
                base_fee_per_gas,
                transactions,
                receipts,
                system_transactions,
            })?;
        }
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn sample() -> Self {
        let mut store = Self::new();
        store
            .insert_block(StoredEvmBlock {
                number: 1,
                hash: [0x91; 32],
                parent_hash: [0x00; 32],
                timestamp: 1_700_000_001,
                is_big_block: false,
                gas_limit: 3_000_000,
                gas_used: 21_000,
                base_fee_per_gas: 100_000_000,
                transactions: vec![StoredEvmTx {
                    hash: [0x92; 32],
                    from: [0x93; 20],
                    to: Some([0x94; 20]),
                    value: 1_000,
                    gas: 21_000,
                    gas_price: 150_000_000,
                    nonce: 0,
                    input: vec![0xaa, 0xbb],
                    dynamic_fee: Some(DynamicFee {
                        max_fee_per_gas: 200_000_000,
                        max_priority_fee_per_gas: 50_000_000,
                    }),
                    tx_type: 2,
                }],
                receipts: vec![StoredEvmReceipt {
                    status: 1,
                    gas_used: 21_000,
                    cumulative_gas_used: 21_000,
                    logs: vec![StoredEvmLog {
                        address: [0x94; 20],
                        topics: vec![[0x95; 32]],
                        data: vec![0x01, 0x02],
                    }],
                }],
                system_transactions: vec![StoredEvmTx {
                    hash: [0x96; 32],
                    from: [0x22; 20],
                    to: Some([0x93; 20]),
                    value: 5_000,
                    gas: 21_000,
                    gas_price: 0,
                    nonce: 0,
                    input: Vec::new(),
                    dynamic_fee: None,
                    tx_type: 0,
                }],
            })
            .expect("sample block satisfies invariants");
        store
    }
}

fn derive_tx_hash(block_number: u64, tx_index: u64, salt: u64, tx: &Transaction) -> [u8; 32] {
    let mut pre = Vec::with_capacity(264 + tx.data.len());
    pre.extend_from_slice(TX_HASH_DOMAIN);
    pre.extend_from_slice(&block_number.to_be_bytes());
    pre.extend_from_slice(&tx_index.to_be_bytes());
    pre.extend_from_slice(&tx.caller);
    match tx.kind {
        TxKind::Call(to) => {
            pre.push(1);
            pre.extend_from_slice(&to);
        }
        TxKind::Create => pre.push(0),
    }
    pre.extend_from_slice(&tx.nonce.to_be_bytes());
    pre.extend_from_slice(&tx.value.to_be_bytes());
    pre.extend_from_slice(&tx.gas_limit.to_be_bytes());
    pre.extend_from_slice(&tx.max_fee_per_gas.to_be_bytes());
    pre.extend_from_slice(&tx.max_priority_fee_per_gas.to_be_bytes());
    pre.extend_from_slice(&(tx.data.len() as u64).to_be_bytes());
    pre.extend_from_slice(&tx.data);
    pre.extend_from_slice(&(tx.access_list.len() as u64).to_be_bytes());
    for item in &tx.access_list {
        pre.extend_from_slice(&item.address);
        pre.extend_from_slice(&(item.slots.len() as u64).to_be_bytes());
        for slot in &item.slots {
            pre.extend_from_slice(slot);
        }
    }
    if salt != 0 {
        pre.extend_from_slice(&salt.to_be_bytes());
    }
    keccak256(&pre)
}

#[allow(clippy::too_many_arguments)]
fn compute_block_hash(
    cfg: &ExecutorConfig,
    number: u64,
    parent_hash: &[u8; 32],
    timestamp: u64,
    is_big_block: bool,
    gas_limit: u64,
    gas_used: u64,
    base_fee_per_gas: u64,
    transactions: &[StoredEvmTx],
    receipts: &[StoredEvmReceipt],
    bloom: &[u8; 256],
    salt: u64,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(520 + transactions.len() * 64);
    pre.extend_from_slice(BLOCK_HASH_DOMAIN);
    pre.extend_from_slice(&cfg.chain_id.to_be_bytes());
    pre.extend_from_slice(&number.to_be_bytes());
    pre.extend_from_slice(parent_hash);
    pre.extend_from_slice(&timestamp.to_be_bytes());
    pre.push(u8::from(is_big_block));
    pre.extend_from_slice(&gas_limit.to_be_bytes());
    pre.extend_from_slice(&gas_used.to_be_bytes());
    pre.extend_from_slice(&base_fee_per_gas.to_be_bytes());
    pre.extend_from_slice(&cfg.coinbase);
    pre.extend_from_slice(&cfg.prevrandao);
    pre.extend_from_slice(bloom);
    pre.extend_from_slice(&(transactions.len() as u64).to_be_bytes());
    for (tx, receipt) in transactions.iter().zip(receipts) {
        pre.extend_from_slice(&tx.hash);
        pre.push(receipt.status);
        pre.extend_from_slice(&receipt.cumulative_gas_used.to_be_bytes());
        pre.extend_from_slice(&(receipt.logs.len() as u64).to_be_bytes());
        for log in &receipt.logs {
            pre.extend_from_slice(&log.address);
            pre.extend_from_slice(&(log.topics.len() as u64).to_be_bytes());
            for topic in &log.topics {
                pre.extend_from_slice(topic);
            }
            pre.extend_from_slice(&(log.data.len() as u64).to_be_bytes());
            pre.extend_from_slice(&log.data);
        }
    }
    if salt != 0 {
        pre.extend_from_slice(&salt.to_be_bytes());
    }
    keccak256(&pre)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encode_decode_roundtrip_and_tamper_controls() {
        assert!(EvmBlockStore::new().encode().is_empty());
        assert_eq!(EvmBlockStore::decode_canonical(&[]).unwrap(), EvmBlockStore::new());
        // Non-canonical empty encoding `[0]` must be refused.
        assert!(EvmBlockStore::decode_canonical(&[0]).is_err());

        let sample = EvmBlockStore::sample();
        let encoded = sample.encode();
        assert!(!encoded.is_empty());
        let decoded = EvmBlockStore::decode_canonical(&encoded).unwrap();
        assert_eq!(decoded, sample);

        // Trailing bytes and truncated prefixes must be refused.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(EvmBlockStore::decode_canonical(&trailing).is_err());
        assert!(EvmBlockStore::decode_canonical(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn insert_block_enforces_uniqueness_and_keeps_store_restorable() {
        let mut store = EvmBlockStore::sample();
        let snapshot = store.clone();
        let base_block = store.block_by_number(1).unwrap().clone();

        // Duplicate block hash at a different height is rejected without mutating store.
        let mut dup_block_hash = base_block.clone();
        dup_block_hash.number = 2;
        dup_block_hash.transactions[0].hash = [0xa1; 32];
        assert_eq!(
            store.insert_block(dup_block_hash),
            Err("duplicate evm block hash".into())
        );
        assert_eq!(store, snapshot);

        // Duplicate tx hash across blocks is rejected without mutating store.
        let mut dup_tx_cross = base_block.clone();
        dup_tx_cross.number = 2;
        dup_tx_cross.hash = [0xb2; 32];
        assert_eq!(
            store.insert_block(dup_tx_cross),
            Err("duplicate evm transaction hash".into())
        );
        assert_eq!(store, snapshot);

        // Duplicate tx hash within a single block is rejected without mutating store.
        let mut dup_tx_intra = base_block.clone();
        dup_tx_intra.number = 2;
        dup_tx_intra.hash = [0xb3; 32];
        dup_tx_intra.transactions[0].hash = [0xc1; 32];
        dup_tx_intra.transactions.push(dup_tx_intra.transactions[0].clone());
        dup_tx_intra.receipts.push(dup_tx_intra.receipts[0].clone());
        assert_eq!(
            store.insert_block(dup_tx_intra),
            Err("duplicate evm transaction hash".into())
        );
        assert_eq!(store, snapshot);

        // Mismatched tx/receipt counts are rejected without mutating store.
        let mut mismatched = base_block.clone();
        mismatched.number = 2;
        mismatched.hash = [0xb4; 32];
        mismatched.transactions[0].hash = [0xc2; 32];
        mismatched.receipts.clear();
        assert_eq!(
            store.insert_block(mismatched),
            Err("evm block transaction and receipt counts differ".into())
        );
        assert_eq!(store, snapshot);

        // Replacing the same block height with its own hashes succeeds and stays restorable.
        assert_eq!(store.insert_block(base_block), Ok(()));
        assert_eq!(
            EvmBlockStore::decode_canonical(&store.encode()).unwrap(),
            store
        );
    }

    #[test]
    fn from_execution_checked_deduplicates_intra_and_cross_block_tx_hashes() {
        let dir = std::env::temp_dir().join(format!(
            "hl-evm-blocks-dedup-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let mut engine = crate::engine::NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();

        let alice = [0x11; 20];
        let bob = [0x22; 20];
        engine.evm_state_mut().set_account(
            alice,
            evm::EvmAccountRecord { nonce: 0, balance: 10u128.pow(20), code_hash: [0; 32] },
        );
        let mut sink: Vec<evm::L1Effect> = Vec::new();

        // Block 1: two transactions carrying the SAME non-zero caller hash `[0xdd; 32]`.
        engine
            .apply_block(crate::engine::NodeBlock {
                height: 1,
                round: 2,
                proposer_id: 0,
                tx_payload: Vec::new(),
                evm_kvs_writes: Vec::new(),
            })
            .unwrap();
        let mut tx_a = Transaction::legacy(
            alice,
            TxKind::Call(bob),
            0,
            U256::from_u64(1),
            Vec::new(),
            21_000,
            U256::from_u64(100_000_000),
        );
        tx_a.hash = [0xdd; 32];
        let mut tx_b = tx_a.clone();
        tx_b.nonce = 1;
        engine
            .build_small_evm_block_and_apply_l1_effects(
                1_700_000_001,
                100_000_000,
                evm::HyperEvmSpecId::Prague,
                ExecutorConfig::default(),
                &[tx_a.clone(), tx_b],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();
        let b1_tx1_hash = {
            let b1 = engine.evm_block_at(1).unwrap();
            assert_eq!(b1.transactions.len(), 2);
            assert_eq!(b1.transactions[0].hash, [0xdd; 32]);
            assert_ne!(b1.transactions[1].hash, [0xdd; 32]);
            b1.transactions[1].hash
        };

        // Block 2: another transaction reusing `[0xdd; 32]` from block 1.
        engine
            .apply_block(crate::engine::NodeBlock {
                height: 2,
                round: 4,
                proposer_id: 0,
                tx_payload: Vec::new(),
                evm_kvs_writes: Vec::new(),
            })
            .unwrap();
        let mut tx_c = tx_a;
        tx_c.nonce = 2;
        engine
            .build_small_evm_block_and_apply_l1_effects(
                1_700_000_002,
                100_000_000,
                evm::HyperEvmSpecId::Prague,
                ExecutorConfig::default(),
                &[tx_c],
                None,
                &|_, _| false,
                &mut sink,
            )
            .unwrap();
        let b2 = engine.evm_block_at(2).unwrap();
        assert_eq!(b2.transactions.len(), 1);
        assert_ne!(b2.transactions[0].hash, [0xdd; 32]);
        assert_ne!(b2.transactions[0].hash, b1_tx1_hash);

        // Persisted checkpoint MUST restore cleanly without failing `decode_canonical`.
        engine.persist_checkpoint().unwrap();
        let expected_blocks = engine.evm_blocks().clone();
        drop(engine);
        let restored = crate::engine::NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
        assert_eq!(restored.evm_blocks(), &expected_blocks);
        drop(restored);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
