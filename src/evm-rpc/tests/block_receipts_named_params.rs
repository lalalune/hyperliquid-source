use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

const HASH: [u8; 32] = [0x10; 32];

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 1,
        hash: [0xb1; 32],
        parent_hash: [0; 32],
        timestamp: 0x6000_0000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![HASH],
        system_transactions: Vec::new(),
    });
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: HASH,
            block_hash: [0xb1; 32],
            block_number: 1,
            tx_index: 0,
            from: [0x5a; 20],
            to: Some([0x33; 20]),
            value: 0,
            gas: 21_000,
            gas_price: 9,
            nonce: 0,
            input: Vec::new(),
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash: HASH,
            block_hash: [0xb1; 32],
            block_number: 1,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
            tx_type: 0,
        },
    );
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0))
}

#[test]
fn named_params_resolve_like_positional() {
    let mut srv = seeded_server();
    for params in [r#"["0x1"]"#, r#"{"block_id":"0x1"}"#, r#"{"blockId":"latest"}"#] {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":{params}}}"#
        );
        let reply = srv.handle_http_body(body.as_bytes()).1;
        assert!(reply.contains(r#""result":[{"type":"0x0""#), "{params}: {reply}");
        assert!(reply.contains(r#""blockNumber":"0x1""#), "{params}: {reply}");
    }
    // Both aliases at once, a missing selector, and a wrong key stay invalid.
    for params in [
        r#"{"block_id":"0x1","blockId":"0x1"}"#,
        r#"{}"#,
        r#"{"hash":"0x1"}"#,
    ] {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":{params}}}"#
        );
        let reply = srv.handle_http_body(body.as_bytes()).1;
        assert!(reply.contains(r#""code":-32602"#), "{params}: {reply}");
    }
}
