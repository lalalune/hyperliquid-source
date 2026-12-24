use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock};
use global_constants::ChainName;

fn server(syncing: bool) -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.syncing = syncing;
    backend.insert_block(RpcBlock {
        number: 42,
        hash: [0x2a; 32],
        parent_hash: [0u8; 32],
        timestamp: 1_700_000_000,
        is_big_block: false,
        gas_limit: 2_000_000,
        gas_used: 0,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![],
        system_transactions: vec![],
    });
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn eth_syncing_is_false_or_a_status_object_never_true() {
    let req = br#"{"jsonrpc":"2.0","id":1,"method":"eth_syncing","params":[]}"#;

    let (code, body) = server(false).handle_http_body(req);
    assert_eq!(code, 200);
    assert_eq!(body, r#"{"jsonrpc":"2.0","id":1,"result":false}"#);

    // Ethereum JSON-RPC defines the syncing result as a status object;
    // `true` is not a valid result and breaks typed clients.
    let (code, body) = server(true).handle_http_body(req);
    assert_eq!(code, 200);
    assert_eq!(
        body,
        r#"{"jsonrpc":"2.0","id":1,"result":{"startingBlock":"0x0","currentBlock":"0x2a","highestBlock":"0x2a"}}"#
    );
}
