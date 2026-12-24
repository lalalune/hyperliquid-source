use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

#[test]
fn parse_hex_u64_rejects_leading_plus_sign() {
    assert_eq!(JsonVal::Str("0x0".into()).as_u64_strict(), Some(0));
    assert_eq!(JsonVal::Str("0x1a".into()).as_u64_strict(), Some(0x1a));
    assert_eq!(JsonVal::Str("0x+0".into()).as_u64_strict(), None);
    assert_eq!(JsonVal::Str("0x+1".into()).as_u64_strict(), None);
    // QUANTITY: lowercase prefix only, no leading zeros ("0x0" is the zero).
    assert_eq!(JsonVal::Str("0X1".into()).as_u64_strict(), None);
    assert_eq!(JsonVal::Str("0x0001".into()).as_u64_strict(), None);
    assert_eq!(JsonVal::Str("0x00".into()).as_u64_strict(), None);
    assert_eq!(JsonVal::Str("0x10".into()).as_u64_strict(), Some(0x10));

    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let block_hash = [0xb1; 32];
    let tx_hash = [0xc1; 32];
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash,
            block_number: 1,
            tx_index: 0,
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
            tx_hash,
            block_hash,
            block_number: 1,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            tx_type: 0,
            logs: vec![],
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
        tx_hashes: vec![tx_hash],
        system_transactions: vec![],
    });
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0));

    let (_, reply_by_num) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x+0"]}"#,
    );
    assert!(
        reply_by_num.contains("-32602"),
        "expected -32602 for 0x+0 index, got: {reply_by_num}"
    );

    let hash_hex = format!("0x{}", "b1".repeat(32));
    let req_by_hash = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionByBlockHashAndIndex","params":["{hash_hex}","0x+0"]}}"#
    );
    let (_, reply_by_hash) = srv.handle_http_body(req_by_hash.as_bytes());
    assert!(
        reply_by_hash.contains("-32602"),
        "expected -32602 for 0x+0 index by hash, got: {reply_by_hash}"
    );

    let (_, reply_padded) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x0000"]}"#,
    );
    assert!(
        reply_padded.contains("-32602"),
        "expected -32602 for 0x0000 index, got: {reply_padded}"
    );
}
