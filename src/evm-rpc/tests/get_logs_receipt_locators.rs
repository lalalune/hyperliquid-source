//! `eth_getLogs` must report the same locator fields as the receipt reply
//! (issue #18842): a receipt's stored logs carry placeholder locators that
//! `receipt_rpc_logs` rebuilds, so the copies scanned by `eth_getLogs` must be
//! stamped from the receipt metadata on insert instead of being filtered out
//! of their own block or reported with stale placeholder fields.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcLog, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

fn placeholder_log(data: u8) -> RpcLog {
    RpcLog {
        block_number: 0xdead,
        block_hash: [0xee; 32],
        tx_hash: None,
        tx_index: 0xdead,
        log_index: 0xdead,
        address: [0x22; 20],
        topics: vec![[0xe0; 32]],
        data: vec![data],
        block_timestamp: None,
        removed: true,
    }
}

fn insert(backend: &mut InMemoryEvmRpcBackend, tx_index: u64, logs: Vec<RpcLog>) {
    insert_in_block(backend, 7, tx_index, logs);
}

fn insert_in_block(
    backend: &mut InMemoryEvmRpcBackend,
    block_number: u64,
    tx_index: u64,
    logs: Vec<RpcLog>,
) {
    let tx_hash = [0xc0 + tx_index as u8; 32];
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash: [0xb0 + block_number as u8; 32],
            block_number,
            tx_index,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 0,
            gas: 21_000,
            gas_price: 1,
            nonce: tx_index,
            input: vec![],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash,
            block_hash: [0xb0 + block_number as u8; 32],
            block_number,
            tx_index,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000 * (tx_index + 1),
            tx_type: 0,
            logs,
        },
    );
}

#[test]
fn get_logs_stamps_receipt_log_locators() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 7,
        hash: [0xb7; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_007,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![[0xc0; 32], [0xc1; 32]],
        system_transactions: vec![],
    });
    insert(&mut backend, 0, vec![placeholder_log(0xa0)]);
    insert(
        &mut backend,
        1,
        vec![placeholder_log(0xa1), placeholder_log(0xa2)],
    );

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0));
    let (status, body) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x7","toBlock":"0x7"}]}"#,
    );
    assert_eq!(status, 200, "{body}");
    let reply = parse_json(&body).unwrap();
    let logs = reply
        .get_field("result")
        .and_then(JsonVal::as_array)
        .unwrap_or_else(|| panic!("result array in {body}"));
    assert_eq!(logs.len(), 3, "{body}");

    let field = |log: &JsonVal, key: &str| {
        log.get_field(key)
            .and_then(JsonVal::as_str)
            .unwrap_or_else(|| panic!("{key} in {body}"))
            .to_owned()
    };
    let block_hash = format!("0x{}", "b7".repeat(32));
    for (i, log) in logs.iter().enumerate() {
        assert_eq!(field(log, "blockNumber"), "0x7", "{body}");
        assert_eq!(field(log, "blockHash"), block_hash, "{body}");
        assert_eq!(field(log, "logIndex"), format!("0x{i:x}"), "{body}");
        assert_eq!(field(log, "blockTimestamp"), "0x6553f107", "{body}");
        assert_eq!(
            log.get_field("removed"),
            Some(&JsonVal::Bool(false)),
            "{body}"
        );
    }
    assert_eq!(
        field(&logs[0], "transactionHash"),
        format!("0x{}", "c0".repeat(32))
    );
    assert_eq!(field(&logs[0], "transactionIndex"), "0x0");
    assert_eq!(
        field(&logs[1], "transactionHash"),
        format!("0x{}", "c1".repeat(32))
    );
    assert_eq!(field(&logs[1], "transactionIndex"), "0x1");
    assert_eq!(
        field(&logs[2], "transactionHash"),
        format!("0x{}", "c1".repeat(32))
    );
    assert_eq!(field(&logs[2], "transactionIndex"), "0x1");
}

#[test]
fn get_logs_restamps_log_index_for_out_of_order_receipts() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 7,
        hash: [0xb7; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_007,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![[0xc0; 32], [0xc1; 32]],
        system_transactions: vec![],
    });
    // Reverse tx order: tx 1 (2 logs) lands before tx 0 (1 log).
    insert(
        &mut backend,
        1,
        vec![placeholder_log(0xa1), placeholder_log(0xa2)],
    );
    insert(&mut backend, 0, vec![placeholder_log(0xa0)]);

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0));
    let (status, body) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x7","toBlock":"0x7"}]}"#,
    );
    assert_eq!(status, 200, "{body}");
    let reply = parse_json(&body).unwrap();
    let logs = reply
        .get_field("result")
        .and_then(JsonVal::as_array)
        .unwrap_or_else(|| panic!("result array in {body}"));
    assert_eq!(logs.len(), 3, "{body}");
    let field = |log: &JsonVal, key: &str| {
        log.get_field(key)
            .and_then(JsonVal::as_str)
            .unwrap_or_else(|| panic!("{key} in {body}"))
            .to_owned()
    };
    for (i, log) in logs.iter().enumerate() {
        assert_eq!(field(log, "logIndex"), format!("0x{i:x}"), "{body}");
    }
    assert_eq!(field(&logs[0], "transactionIndex"), "0x0", "{body}");
    assert_eq!(field(&logs[1], "transactionIndex"), "0x1", "{body}");
    assert_eq!(field(&logs[2], "transactionIndex"), "0x1", "{body}");
}

#[test]
fn get_logs_restamps_previous_block_when_receipt_moves() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    for number in [7u64, 8] {
        backend.insert_block(RpcBlock {
            number,
            hash: [0xb0 + number as u8; 32],
            parent_hash: [0; 32],
            timestamp: 1_700_000_000 + number,
            is_big_block: false,
            gas_limit: 0,
            gas_used: 0,
            base_fee_per_gas: 0,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: vec![[0xc0; 32], [0xc1; 32]],
            system_transactions: vec![],
        });
    }
    insert(&mut backend, 0, vec![placeholder_log(0xa0)]);
    insert(
        &mut backend,
        1,
        vec![placeholder_log(0xa1), placeholder_log(0xa2)],
    );
    // Move tx 0 to block 8: block 7's remaining logs restart at logIndex 0.
    insert_in_block(&mut backend, 8, 0, vec![placeholder_log(0xa0)]);

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0));
    let (status, body) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x7","toBlock":"0x7"}]}"#,
    );
    assert_eq!(status, 200, "{body}");
    let reply = parse_json(&body).unwrap();
    let logs = reply
        .get_field("result")
        .and_then(JsonVal::as_array)
        .unwrap_or_else(|| panic!("result array in {body}"));
    assert_eq!(logs.len(), 2, "{body}");
    for (i, log) in logs.iter().enumerate() {
        assert_eq!(
            log.get_field("logIndex").and_then(JsonVal::as_str),
            Some(format!("0x{i:x}").as_str()),
            "{body}"
        );
        assert_eq!(
            log.get_field("transactionIndex").and_then(JsonVal::as_str),
            Some("0x1"),
            "{body}"
        );
    }
}
