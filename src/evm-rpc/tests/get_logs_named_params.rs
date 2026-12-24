//! `eth_getLogs` with JSON-RPC named params (`{"filter": {...}}`), the form
//! jsonrpsee generates for the single `filter` argument and the sibling
//! single-field methods already accept here (`number`/`hash` maps).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcLog};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 1,
        hash: [0xb1; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: Vec::new(),
        system_transactions: Vec::new(),
    });
    backend.logs = vec![RpcLog {
        block_number: 1,
        block_hash: [0xb1; 32],
        tx_hash: Some([0xc1; 32]),
        tx_index: 0,
        log_index: 0,
        address: [0x22; 20],
        topics: vec![[0xe0; 32]],
        data: vec![0xde, 0xad],
        block_timestamp: None,
        removed: false,
    }];
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, 1, 1.0, 1.0))
}

#[test]
fn named_filter_params_match_positional() {
    let mut srv = server();
    let filter = r#"{"fromBlock":"0x1","toBlock":"0x1","address":"0x2222222222222222222222222222222222222222"}"#;
    let (_, positional) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{filter}]}}"#)
            .as_bytes(),
    );
    assert!(positional.contains(r#""data":"0xdead""#), "got {positional}");

    let (_, named) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getLogs","params":{{"filter":{filter}}}}}"#)
            .as_bytes(),
    );
    assert!(named.contains(r#""data":"0xdead""#), "got {named}");
    assert!(!named.contains(r#""error""#), "got {named}");
}
