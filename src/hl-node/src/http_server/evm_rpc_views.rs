//! `#115`-grounded parameter decoding, block/tx/receipt/log/feeHistory formatting,
//! and log scanning for `/evm` JSON-RPC methods backed by `NodeEngine`'s persisted
//! `EvmBlockStore`.
//!
//! Anchors:
//! - Parameter names & shapes: `RE-011-i3922-evm-rpc-server-macro` (`#[rpc(server, namespace = "eth")]`).
//! - Missing block-number reads & `pending` -> `null`: `RE-011-i3922-block-number-missing`,
//!   `RE-011-i3922-block-number-siblings` (`0x2a0bf50`, `0x2a238e0`, `0x2a29310`, `0x2a29d30`).
//! - Receipt assembly, bloom, `effectiveGasPrice`, `create_address`: `RE-011-i3922-receipt-logs`,
//!   `RE-011-i3922-receipt-effective-price`, `RE-011-i3922-block-receipts-mapper` (delegated
//!   directly to `evm_rpc::InMemoryEvmRpcBackend::receipt_reply`).
//! - Log scan, chunk checks, topic/address matching, 1 MiB response budget (`-32008`):
//!   `RE-011-i3922-get-logs-limits`, `RE-011-i3922-get-logs-scan` (`0x2a2cb70`, `0x16bffa0`, `0x1450ad0`).
//! - Fee history rows, weighted rewards, and next-block tail: `evm_rpc::fee_history_block`
//!   (`0x2a1fd20`, `0x22e0850`).

use evm_rpc::fee_history_block::{
    BaseFeeParams, RewardTxFields, block_fee_entry, block_reward_percentiles, next_block_fees,
};
use evm_rpc::handlers::{
    LOG_RESPONSE_BUDGET, LOG_SCAN_CHUNK, OVERSIZED_RESPONSE_CODE, OVERSIZED_RESPONSE_MESSAGE,
    log_matches, log_response_cost,
};
use evm_rpc::{
    FeeHistoryRange, FeeHistoryResult, JSONRPC_INTERNAL_ERROR, JsonVal, LogAdmission,
    MSG_INTERNAL_ERROR, NumberSelector, RpcLog, decode_raw_tx_hex, format_log_json, parse_number_text,
};
use global_constants::ChainName;

use crate::engine::NodeEngine;
use crate::evm_blocks::{StoredEvmBlock, StoredEvmTx};

use super::rpc_params::RpcError;

/// Resolve a `NumberSelector` as `#115` `0x2a0bf50` does: `pending` -> `None`,
/// `earliest` -> `Some(0)`, `latest`/`safe`/`finalized` -> `Some(head)`, numeric -> `Some(n)`.
pub(super) fn resolve_number_selector_height(sel: NumberSelector, head: u64) -> Option<u64> {
    match sel.raw_mode {
        4 => None,
        3 => Some(0),
        5 => sel.number,
        _ => Some(head),
    }
}

fn parse_hash32_str(text: &str) -> Result<[u8; 32], RpcError> {
    let bytes = decode_raw_tx_hex(text.as_bytes()).map_err(|_| RpcError::InvalidParams)?;
    bytes.try_into().map_err(|_| RpcError::InvalidParams)
}

/// Format one transaction receipt through `#115`-verified `evm_rpc::InMemoryEvmRpcBackend::receipt_reply`.
pub(super) fn format_receipt_json(
    chain: ChainName,
    block: &StoredEvmBlock,
    tx_index: usize,
) -> Result<String, RpcError> {
    let backend = block.to_single_block_backend(chain);
    let Some(receipt) = block.rpc_receipt(tx_index) else {
        return Ok("null".to_string());
    };
    match backend.receipt_reply(&receipt).map_err(RpcError::Log)? {
        Some(json) => Ok(json),
        None => Ok("null".to_string()),
    }
}

/// Format all receipts of an executed block through `#115`-verified
/// `evm_rpc::InMemoryEvmRpcBackend::receipt_reply`.
pub(super) fn format_block_receipts_json(
    chain: ChainName,
    block: &StoredEvmBlock,
) -> Result<String, RpcError> {
    let backend = block.to_single_block_backend(chain);
    let mut replies = Vec::with_capacity(block.transactions.len());
    for tx_index in 0..block.transactions.len() {
        let Some(receipt) = block.rpc_receipt(tx_index) else {
            continue;
        };
        if let Some(json) = backend.receipt_reply(&receipt).map_err(RpcError::Log)? {
            replies.push(json);
        }
    }
    Ok(format!("[{}]", replies.join(",")))
}

/// Scan executed HyperEVM block logs matching `#115` `0x2a2cb70` (`RE-011-i3922-get-logs-scan`):
/// chunked archive reads of 5 blocks (failing with `-32602 "invalid block range"` on any missing
/// block in a chunk), `toBlock == "earliest"` and `blockHash` checks, `log_matches`, and the
/// 1 MiB response-size budget (`-32008 "Response is too big"` + `"Exceeded max limit of 1048576"`).
pub(super) fn scan_logs_for_engine(
    engine: &NodeEngine,
    raw_filter: &JsonVal,
    query: &LogAdmission,
) -> Result<String, RpcError> {
    // Apply the inclusive row count check at 0x2a0b0ec even for an empty
    // archive. Only a complete scan with no matches can return an empty list.
    let filter_block_hash = match raw_filter.get_field("blockHash") {
        Some(JsonVal::Str(text)) => Some(parse_hash32_str(text)?),
        _ => None,
    };
    let to_earliest = match raw_filter.get_field("toBlock") {
        Some(JsonVal::Str(text)) => {
            parse_number_text(text).is_ok_and(|sel| sel.raw_mode == 3)
        }
        _ => false,
    };

    let mut budget = LOG_RESPONSE_BUDGET;
    let mut formatted = Vec::new();
    for number in query.from_block..=query.to_block {
        if (number - query.from_block).is_multiple_of(LOG_SCAN_CHUNK) {
            let end = number.saturating_add(LOG_SCAN_CHUNK - 1).min(query.to_block);
            let stored = engine.evm_blocks().blocks().range(number..=end).count() as u64;
            if stored != end - number + 1 {
                return Err(RpcError::Log(evm_rpc::RpcError::invalid_params(
                    "invalid block range",
                )));
            }
        }
        let block = engine
            .evm_block_at(number)
            .expect("chunk presence check verified block exists");
        let skip = to_earliest || filter_block_hash.is_some_and(|hash| hash != block.hash);
        let mut log_index = 0u64;
        for (tx_idx, (tx, receipt)) in block.transactions.iter().zip(&block.receipts).enumerate() {
            for log in &receipt.logs {
                let current_log_index = log_index;
                log_index = log_index.saturating_add(1);
                if skip || !log_matches(&query.addresses, &query.topics, &log.address, &log.topics) {
                    continue;
                }
                let cost = log_response_cost(log.topics.len(), log.data.len());
                budget = budget.checked_sub(cost).ok_or_else(|| {
                    RpcError::Log(evm_rpc::RpcError::with_data(
                        OVERSIZED_RESPONSE_CODE,
                        OVERSIZED_RESPONSE_MESSAGE,
                        format!("\"Exceeded max limit of {LOG_RESPONSE_BUDGET}\""),
                    ))
                })?;
                let rpc_log = RpcLog {
                    block_number: block.number,
                    block_hash: block.hash,
                    tx_hash: Some(tx.hash),
                    tx_index: tx_idx as u64,
                    log_index: current_log_index,
                    address: log.address,
                    topics: log.topics.clone(),
                    data: log.data.clone(),
                    block_timestamp: Some(block.timestamp),
                    removed: false,
                };
                formatted.push(format_log_json(&rpc_log));
            }
        }
    }
    Ok(format!("[{}]", formatted.join(",")))
}

/// Compute `eth_feeHistory` over persisted executed EVM blocks through `evm_rpc::fee_history_block`.
/// Matches `#115` `0x2a205d0` (`RE-011-node115-fee-history-range-rows`): any missing block in
/// `oldest..=newest` rejects the whole request with `-32602 "invalid block range"`.
pub(super) fn compute_fee_history(
    engine: &NodeEngine,
    range: FeeHistoryRange,
    percentiles: Option<&[f64]>,
) -> Result<FeeHistoryResult, RpcError> {
    let blocks: Vec<&StoredEvmBlock> = (range.oldest_block..=range.newest_block)
        .filter_map(|height| engine.evm_block_at(height))
        .collect();
    if blocks.len() as u64 != range.count {
        return Err(RpcError::Log(evm_rpc::RpcError::invalid_params("invalid block range")));
    }
    let mut res = FeeHistoryResult {
        oldest_block: range.oldest_block,
        reward: percentiles.map(|_| Vec::with_capacity(blocks.len())),
        ..FeeHistoryResult::default()
    };
    let mut last_header = None;
    for block in blocks {
        let header = block.fee_fields();
        let entry = block_fee_entry(&header);
        res.base_fee_per_gas.push(entry.base_fee_per_gas);
        res.gas_used_ratio.push(entry.gas_used_ratio);
        res.base_fee_per_blob_gas.push(entry.base_fee_per_blob_gas);
        res.blob_gas_used_ratio.push(entry.blob_gas_used_ratio);
        if let (Some(rows), Some(pcts)) = (res.reward.as_mut(), percentiles) {
            let tx_fields: Vec<RewardTxFields> = block
                .transactions
                .iter()
                .map(StoredEvmTx::reward_fields)
                .collect();
            let cumulative: Vec<u64> = block
                .receipts
                .iter()
                .map(|receipt| receipt.cumulative_gas_used)
                .collect();
            let row = block_reward_percentiles(
                &tx_fields,
                &cumulative,
                block.base_fee_per_gas,
                pcts,
            )
            .map_err(|_| {
                RpcError::Log(evm_rpc::RpcError::new(
                    JSONRPC_INTERNAL_ERROR,
                    MSG_INTERNAL_ERROR,
                ))
            })?;
            rows.push(row);
        }
        last_header = Some(header);
    }
    if let Some(last) = last_header {
        let next = next_block_fees(&last, BaseFeeParams::FALLBACK).map_err(|_| {
            RpcError::Log(evm_rpc::RpcError::new(
                JSONRPC_INTERNAL_ERROR,
                MSG_INTERNAL_ERROR,
            ))
        })?;
        res.base_fee_per_gas.push(next.base_fee_per_gas);
        res.base_fee_per_blob_gas.push(next.base_fee_per_blob_gas);
    }
    Ok(res)
}

#[test]
fn restored_transaction_prices_use_caps_and_block_context() {
    use crate::evm_blocks::EvmBlockStore;
    use evm_rpc::DynamicFee;

    let mut block = EvmBlockStore::sample().block_by_number(1).unwrap().clone();
    let system = &mut block.system_transactions[0];
    system.tx_type = 2;
    system.dynamic_fee = Some(DynamicFee {
        max_fee_per_gas: (1 << 64) + 15,
        max_priority_fee_per_gas: 0,
    });
    block.transactions[0].gas_price = 17;
    let mut archive = EvmBlockStore::default();
    archive.insert_block(block).unwrap();
    let restored = EvmBlockStore::decode_canonical(&archive.encode()).unwrap();
    let block = restored.block_by_number(1).unwrap();
    let full = block.json(true);
    let tx = block.transaction_json(0).unwrap();
    assert!(full.contains(&tx));
    assert!(tx.contains(r#""maxFeePerGas":"0xbebc200","maxPriorityFeePerGas":"0x2faf080""#));
    assert!(tx.contains(r#""gasPrice":"0x8f0d180""#));
    assert!(!block.json(false).contains("maxFeePerGas"));
    let system = block.system_transactions_json();
    assert!(system.contains(r#""maxFeePerGas":"0x1000000000000000f","maxPriorityFeePerGas":"0x0""#));
    assert!(system.contains(r#""gasPrice":"0x1000000000000000f""#));
    assert!(system.contains(r#""transactionIndex":"0x0""#));
}
