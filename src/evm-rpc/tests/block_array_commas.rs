use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcLog, RpcReceipt,
    RpcTransaction, logs_bloom, parse_json,
};
use global_constants::ChainName;

fn server_with_missing_first_tx() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let block_hash = [0xb1; 32];
    let missing_hash = [0xaa; 32];
    let present_hash = [0xbb; 32];

    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: present_hash,
            block_hash,
            block_number: 1,
            tx_index: 1,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 1,
            gas: 21_000,
            gas_price: 100_000_000,
            nonce: 0,
            input: vec![],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash: present_hash,
            block_hash,
            block_number: 1,
            tx_index: 1,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            tx_type: 0,
            logs: vec![RpcLog {
                block_number: 1,
                block_hash,
                tx_hash: Some(present_hash),
                tx_index: 1,
                log_index: 0,
                address: [0x33; 20],
                topics: vec![[0x44; 32]],
                data: vec![1, 2, 3],
                block_timestamp: Some(1_700_000_001),
                removed: false,
            }],
        },
    );
    backend.insert_block(RpcBlock {
        number: 1,
        hash: block_hash,
        parent_hash: [0u8; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: SMALL_BLOCK_GAS_LIMIT,
        gas_used: 21_000,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![missing_hash, present_hash],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0))
}

#[test]
fn missing_first_tx_does_not_emit_leading_comma_in_block_or_receipts_json() {
    let mut srv = server_with_missing_first_tx();

    let (status, receipts_reply) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["0x1"]}"#,
    );
    assert_eq!(status, 200);
    let parsed_receipts = parse_json(&receipts_reply)
        .unwrap_or_else(|()| panic!("invalid JSON from eth_getBlockReceipts: {receipts_reply}"));
    assert_eq!(
        parsed_receipts
            .get_field("result")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (status, block_reply) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":2,"method":"eth_getBlockByNumber","params":["0x1",true]}"#,
    );
    assert_eq!(status, 200);
    let parsed_block = parse_json(&block_reply)
        .unwrap_or_else(|()| panic!("invalid JSON from eth_getBlockByNumber: {block_reply}"));
    assert_eq!(
        parsed_block
            .get_field("result")
            .unwrap()
            .get_field("transactions")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn admitted_blocks_have_an_empty_uncle_array_in_both_transaction_views() {
    let mut server = server_with_missing_first_tx();
    let hash = format!("0x{}", "b1".repeat(32));
    for (method, selector) in [
        ("eth_getBlockByNumber", "0x1"),
        ("eth_getBlockByHash", hash.as_str()),
    ] {
        for full in [false, true] {
            let request = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{selector}",{full}]}}"#
            );
            let (status, body) = server.handle_http_body(request.as_bytes());
            assert_eq!(status, 200);
            let reply = parse_json(&body).unwrap();
            let result = reply.get_field("result").unwrap();
            assert!(
                result
                    .get_field("uncles")
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(body.matches(r#""uncles":"#).count(), 1);
            assert!(body.contains(r#""uncles":[],"transactions":"#));
        }
    }
}

#[test]
fn block_object_carries_empty_ommers_sha3_uncles_in_both_transaction_views() {
    let mut server = server_with_missing_first_tx();
    let hash = format!("0x{}", "b1".repeat(32));
    for (method, selector) in [
        ("eth_getBlockByNumber", "0x1"),
        ("eth_getBlockByHash", hash.as_str()),
    ] {
        for full in [false, true] {
            let request = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{selector}",{full}]}}"#
            );
            let (status, body) = server.handle_http_body(request.as_bytes());
            assert_eq!(status, 200);
            let reply = parse_json(&body).unwrap();
            let result = reply.get_field("result").unwrap();
            assert_eq!(
                result.get_field("sha3Uncles").unwrap().as_str(),
                Some("0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347")
            );
            assert_eq!(body.matches(r#""sha3Uncles":"#).count(), 1);
        }
    }
}

#[test]
fn block_object_carries_logs_bloom_of_its_receipt_logs() {
    let mut server = server_with_missing_first_tx();
    let (status, body) = server.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1",false]}"#,
    );
    assert_eq!(status, 200);
    let reply = parse_json(&body).unwrap();
    let bloom = reply
        .get_field("result")
        .unwrap()
        .get_field("logsBloom")
        .unwrap()
        .as_str()
        .unwrap();
    // DATA, 256 bytes: "0x" + 512 hex chars, and non-zero for a block with a log.
    assert_eq!(bloom.len(), 514);
    assert!(bloom[2..].chars().any(|c| c != '0'));
    let expected_log = RpcLog {
        block_number: 1,
        block_hash: [0xb1; 32],
        tx_hash: Some([0xbb; 32]),
        tx_index: 1,
        log_index: 0,
        address: [0x33; 20],
        topics: vec![[0x44; 32]],
        data: vec![1, 2, 3],
        block_timestamp: Some(1_700_000_001),
        removed: false,
    };
    let expected: String = logs_bloom(&[expected_log])
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(bloom, format!("0x{expected}"));
}
