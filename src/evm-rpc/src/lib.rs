#![forbid(unsafe_code)]
//! Node #115 `evm_rpc` component reconstruction.
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

mod block_id;
pub mod block_read;
pub mod block_query;
pub mod block_view;
pub mod fee_history;
pub mod fee_history_block;
mod fee_history_result;
pub mod forwarder;
pub mod gas_price;
pub mod handlers;
pub mod limiter;
pub mod method_router;
/// Positional JSON-RPC parameters as read by node #115.
/// The text keeps its opening bracket. Each read consumes one separator, one
/// JSON value and the following whitespace. The shape is that of the public
/// jsonrpsee parameter sequence.
pub mod param_sequence;
pub mod permit_pools;
pub mod registration;
pub mod request_admission;
pub mod request_future;
pub mod request_poll;
pub mod store;
pub mod storage_key_read;
pub mod system_tx;
pub mod transaction;

pub use block_id::{parse_block_id_text, BlockIdText, BlockIdTextError};
pub use fee_history::{
    compute_fee_history_range, select_weighted_rewards, validate_reward_percentiles,
    FeeHistoryError, FeeHistoryRange, RewardRow, BLOB_GAS_DIVISOR, MAX_FEE_HISTORY_BLOCKS,
    MAX_REWARD_PERCENTILES,
};
pub use fee_history_result::FeeHistoryResult;
pub use forwarder::{
    build_send_raw_tx_json_rpc, decode_raw_tx_hex, encode_raw_tx_hex, forward_url_for_selector,
    ForwardError, ForwardErrorKind, HexDecodeError, MAINNET_EVM_RPC_URL, TESTNET_EVM_RPC_URL,
};
pub use limiter::{
    log_range_charge, log_scan_needs_permit, validate_log_filter_limits, ExpensiveCallLimiter,
    LimiterSelector, PermitOutcome, EXPENSIVE_CALL_PERMIT_METRIC, LOG_BLOCK_RANGE_ERROR,
    LOG_FILTER_LIMIT_ERROR, MAX_FILTER_ITEMS, MAX_LOG_BLOCK_RANGE, MAX_PERMIT_COUNT,
    RATE_LIMITED_CODE, RATE_LIMITED_MESSAGE,
};
pub use method_router::{
    MethodRouter, RouterError, EVM_RPC_ALL_METHOD_COUNT, EVM_RPC_CORE_METHODS,
    EVM_RPC_EXTRA_METHODS, EVM_RPC_WRITE_FORWARD_METHOD, JSONRPC_CONTENT_TYPE,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_SERVER_ERROR,
};
pub use node115_block_number_text::{parse_number_text, NumberSelector, ParseError as BlockNumberParseError};
pub use node115_storage_key_builder::{
    build_storage_key, storage_key_suffix, ADDRESS_BYTES, SLOT_BYTES, STORAGE_KEY_SUFFIX_BYTES,
};
pub use store::{build_block_height_key, decode_block_height_suffix, SYSTEM_TXS_BY_BLOCK_TABLE};
pub use system_tx::{
    build_system_transactions, build_system_transactions_lazy_hash, encode_erc20_transfer_calldata,
    erc20_system_address, format_rpc_system_transaction_json, format_rpc_system_transactions_json,
    legacy_zero_sig_v, resolve_system_tx_sender, system_tx_hash, system_tx_rlp_signed_zero,
    AccessListItem, RpcSystemTransaction, SignedAuthorizationWire, SpotTokenRegistry,
    SystemTxBlockHeader, SystemTxBuilderClient, SystemTxRow, SystemTxWire, TransactionWire,
    TxEip1559Wire, TxEip2930Wire, TxEip4844Wire, TxEip7702Wire, TxLegacyWire,
    ERC20_SYSTEM_ADDRESS_PREFIX, ERC20_TRANSFER_SELECTOR, SYSTEM_TXS_BY_BLOCK_LABEL,
    SYSTEM_TX_STOP_SENTINEL,
};

pub use handlers::{
    admit_log_filter, admit_log_query, evm_chain_id_for, format_log_json, parse_json, receipt_blob_gas_used, invalid_block_height, receipt_effective_gas_price, receipt_prefix, receipt_price, receipt_rpc_logs, logs_bloom, create_address,
    DynamicFee, EvmRpcServer, InMemoryEvmRpcBackend, JsonVal, LogAdmission, LogBounds, ResolvedBlock, RpcBlock, RpcError, RpcLog, RpcReceipt, RpcTransaction,
    BLOCK_NOT_FOUND_CODE, EVM_RPC_MAX_BODY_BYTES, HYPER_EVM_MAINNET_CHAIN_ID,
    HYPER_EVM_TESTNET_CHAIN_ID, MSG_INTERNAL_ERROR, MSG_INVALID_PARAMS, MSG_INVALID_REQUEST,
    MSG_METHOD_NOT_FOUND, MSG_PARSE_ERROR,
};

#[cfg(test)]
mod get_block_full_txs_tests {
    use super::*;
    use evm::SMALL_BLOCK_GAS_LIMIT;
    use global_constants::ChainName;

    #[test]
    fn get_block_rejects_non_bool_full_txs_param() {
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        let b1_hash = [0xb1; 32];
        backend.insert_block(RpcBlock {
            number: 1,
            hash: b1_hash,
            parent_hash: [0u8; 32],
            timestamp: 1_700_000_001,
            is_big_block: false,
            gas_limit: SMALL_BLOCK_GAS_LIMIT,
            gas_used: 0,
            base_fee_per_gas: 200_000_000,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: vec![],
            system_transactions: vec![],
        });
        let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
        let hash_hex = format!("0x{}", "b1".repeat(32));

        for (id, data, req) in [
            (
                "1",
                r#"invalid type: string \"true\", expected a boolean at line 1 column 6"#,
                r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1","true"]}"#.to_string(),
            ),
            (
                "2",
                r#"invalid type: integer `1`, expected a boolean at line 1 column 1"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["0x1",1]}"#.to_string(),
            ),
            (
                "3",
                r#"invalid type: string \"true\", expected a boolean at line 1 column 6"#,
                format!(r#"{{"jsonrpc":"2.0","id":3,"method":"eth_getBlockByHash","params":["{hash_hex}","true"]}}"#),
            ),
            (
                "4",
                r#"invalid type: null, expected a boolean at line 1 column 4"#,
                format!(r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getBlockByHash","params":["{hash_hex}",null]}}"#),
            ),
        ] {
            let (status, body) = server.handle_http_body(req.as_bytes());
            assert_eq!(status, 200);
            assert_eq!(
                body,
                format!(r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32602,"message":"Invalid params","data":"{data}"}}}}"#)
            );
        }

        let (status, body) = server.handle_http_body(
            br#"{"jsonrpc":"2.0","id":5,"method":"eth_getBlockByNumber","params":["0x1",false]}"#,
        );
        assert_eq!(status, 200);
        assert!(body.contains(r#""result":{"#), "unexpected response: {body}");

        let (status, body) = server.handle_http_body(
            br#"{"jsonrpc":"2.0","id":6,"method":"eth_getBlockByNumber","params":["0x1"]}"#,
        );
        assert_eq!(status, 200);
        assert_eq!(
            body,
            r#"{"jsonrpc":"2.0","id":6,"error":{"code":-32602,"message":"Invalid params","data":"No more params"}}"#
        );
    }
}
