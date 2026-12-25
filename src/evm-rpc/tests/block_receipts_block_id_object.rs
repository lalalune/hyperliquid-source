use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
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
            value: 42,
            gas: 21_000,
            gas_price: 100_000_000,
            nonce: 6,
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
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

fn call(srv: &mut EvmRpcServer, param: &str) -> String {
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":[{param}]}}"#
    );
    let (status, body) = srv.handle_http_body(req.as_bytes());
    assert_eq!(status, 200);
    body
}

#[test]
fn get_block_receipts_accepts_eip1898_object_block_id() {
    let mut srv = server();
    let hash = format!("0x{}", "b1".repeat(32));
    let tx = format!("0x{}", "c1".repeat(32));
    for param in [
        format!(r#"{{"blockHash":"{hash}"}}"#),
        format!(r#"{{"blockHash":"{hash}","requireCanonical":true}}"#),
        format!(r#"{{"blockHash":"{hash}","requireCanonical":false}}"#),
        r#"{"blockNumber":"0x1"}"#.to_string(),
        r#"{"blockNumber":"latest"}"#.to_string(),
    ] {
        let body = call(&mut srv, &param);
        assert!(body.contains(&tx), "param={param} got {body}");
    }

    // Unknown hash in object form replies null, like the bare-string form.
    let unknown = format!("0x{}", "ff".repeat(32));
    let body = call(&mut srv, &format!(r#"{{"blockHash":"{unknown}"}}"#));
    assert!(body.contains(r#""result":null"#), "got {body}");

    // The arms are exclusive, requireCanonical is a bool on the hash arm, and
    // #115 rejects any other key (0x26e3cec).
    for param in [
        format!(r#"{{"blockHash":"{hash}","blockNumber":"0x1"}}"#),
        format!(r#"{{"blockHash":"{hash}","requireCanonical":null}}"#),
        r#"{"blockNumber":"0x1","requireCanonical":true}"#.to_string(),
        r#"{"blockNumber":"0x1","extra":0}"#.to_string(),
        r#"{}"#.to_string(),
    ] {
        let body = call(&mut srv, &param);
        assert!(body.contains(r#""code":-32602"#), "param={param} got {body}");
    }
}
