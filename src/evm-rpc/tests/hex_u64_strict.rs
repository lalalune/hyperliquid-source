use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

#[test]
fn index_text_takes_a_plus_sign_and_no_other_sign() {
    assert_eq!(JsonVal::Str("0x0".into()).as_u64_strict(), Some(0));
    assert_eq!(JsonVal::Str("0x1a".into()).as_u64_strict(), Some(0x1a));
    // #115's decoder 0x26e6440 skips one `+` (0x26e697f) and no `-`.
    assert_eq!(JsonVal::Str("0x+0".into()).as_u64_strict(), Some(0));
    assert_eq!(JsonVal::Str("0x+1".into()).as_u64_strict(), Some(1));
    assert_eq!(JsonVal::Str("0x-0".into()).as_u64_strict(), None);
    assert_eq!(JsonVal::Str("0X0".into()).as_u64_strict(), None);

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

    let hash_hex = format!("0x{}", "b1".repeat(32));
    let tx_hex = format!("0x{}", "c1".repeat(32));
    for (index, read) in [
        ("0x0", true),
        ("0x0000", true),
        ("0x+0", true),
        ("0", true),
        ("+0", true),
        ("0X0", false),
        ("0x-0", false),
        ("-0", false),
        ("0x", false),
        ("", false),
    ] {
        for (method, block) in [
            ("eth_getTransactionByBlockNumberAndIndex", "0x1"),
            ("eth_getTransactionByBlockHashAndIndex", hash_hex.as_str()),
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{block}","{index}"]}}"#
            );
            let (_, reply) = srv.handle_http_body(body.as_bytes());
            let expected = if read { tx_hex.as_str() } else { "-32602" };
            assert!(reply.contains(expected), "{method} {index:?}: {reply}");
        }
    }
}
