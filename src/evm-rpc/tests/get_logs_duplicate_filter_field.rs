//! `eth_getLogs` filter objects with a repeated known field (`address`,
//! `fromBlock`, ...) are a duplicate-field decode error (-32602), like the
//! named-parameter, fee-history and storage readers. They must not silently
//! keep the last value and return logs for it.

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

fn call(srv: &mut EvmRpcServer, filter: &str) -> String {
    let (_, reply) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{filter}]}}"#)
            .as_bytes(),
    );
    reply
}

#[test]
fn duplicate_known_filter_field_is_invalid_params() {
    let mut srv = server();
    // Baseline: the single-field filter returns the stored log.
    let ok = call(
        &mut srv,
        r#"{"fromBlock":"0x1","toBlock":"0x1","address":"0x2222222222222222222222222222222222222222"}"#,
    );
    assert!(ok.contains(r#""data":"0xdead""#), "got {ok}");

    // A second `address` (here the matching one last) must not win silently.
    let dup_address = call(
        &mut srv,
        r#"{"fromBlock":"0x1","toBlock":"0x1","address":"0x1111111111111111111111111111111111111111","address":"0x2222222222222222222222222222222222222222"}"#,
    );
    assert!(dup_address.contains(r#""code":-32602"#), "got {dup_address}");
    assert!(!dup_address.contains("0xdead"), "got {dup_address}");

    // Same for a repeated bound.
    let dup_bound = call(
        &mut srv,
        r#"{"fromBlock":"0x0","fromBlock":"0x1","toBlock":"0x1"}"#,
    );
    assert!(dup_bound.contains(r#""code":-32602"#), "got {dup_bound}");
    assert!(!dup_bound.contains("0xdead"), "got {dup_bound}");
}

/// #115 `0x26e7d4e`: a member that is none of the five names is an `unknown field` error.
#[test]
fn unknown_filter_field_is_invalid_params() {
    let mut srv = server();
    for member in [r#""limit":1"#, r#""from_block":"0x1""#, r#""Address":null"#, r#""":null"#] {
        let reply = call(&mut srv, &format!(r#"{{"fromBlock":"0x1","toBlock":"0x1",{member}}}"#));
        assert!(reply.contains(r#""code":-32602"#), "{member}: got {reply}");
        assert!(!reply.contains("0xdead"), "{member}: got {reply}");
    }
    // Every known member may appear once, in any order, and a null one is absent.
    let reply = call(
        &mut srv,
        r#"{"blockHash":null,"topics":null,"address":null,"toBlock":"0x1","fromBlock":"0x1"}"#,
    );
    assert!(reply.contains("0xdead"), "got {reply}");
}
