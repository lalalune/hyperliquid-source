//! `eth_getBlockByHash` takes the same B256 hash as its by-hash siblings
//! (`eth_getBlockTransactionCountByHash`, `eth_getSystemTxsByBlockHash`,
//! `eth_getTransactionByBlockHashAndIndex`), which all accept the 32-byte
//! array form through `parse_single_hash_param`. It alone used the
//! string-only parser, so the array form was invalid params here only.

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock};
use global_constants::ChainName;

fn backend() -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 5,
        hash: [0x85; 32],
        parent_hash: [0; 32],
        timestamp: 0x6000_0000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: Vec::new(),
        system_transactions: Vec::new(),
    });
    backend
}

fn call(backend: &InMemoryEvmRpcBackend, method: &str, params: &str) -> String {
    let mut srv = EvmRpcServer::new(backend.clone(), ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#
    );
    srv.handle_http_body(body.as_bytes()).1
}

#[test]
fn byte_array_block_hash_matches_hex_string() {
    let state = backend();
    let hash = [0x85u8; 32];
    let hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let expected = call(&state, "eth_getBlockByHash", &format!(r#"["0x{hex}",false]"#));
    assert!(expected.contains(r#""result":{"#), "{expected}");
    assert_eq!(
        call(&state, "eth_getBlockByHash", &format!(r#"[{hash:?},false]"#)),
        expected
    );
    // Named form too, and a short array is still invalid params.
    assert_eq!(
        call(
            &state,
            "eth_getBlockByHash",
            &format!(r#"{{"hash":{hash:?},"full":false}}"#)
        ),
        expected
    );
    // The by-hash sibling already accepts the array form.
    assert!(
        call(&state, "eth_getBlockTransactionCountByHash", &format!(r#"[{hash:?}]"#))
            .contains(r#""result":"0x0""#)
    );
    assert!(
        call(&state, "eth_getBlockByHash", &format!(r#"[{:?},false]"#, [0u8; 31]))
            .contains(r#""code":-32602"#)
    );
}
