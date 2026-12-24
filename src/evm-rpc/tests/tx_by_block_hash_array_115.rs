//! `eth_getTransactionByBlockHashAndIndex` decodes its hash through the same
//! #115 entry (`0x2d0fc60`) as the single-hash methods, so the 32-byte array
//! form those methods accept must work here too, not only the hex string.

use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcTransaction,
};
use global_constants::ChainName;

const HEAD: u64 = 5;
const TX: [u8; 32] = [0x10; 32];

fn backend() -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: HEAD,
        hash: [HEAD as u8 | 0x80; 32],
        parent_hash: [0; 32],
        timestamp: 0x6000_0000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![TX],
        system_transactions: Vec::new(),
    });
    backend.transactions.insert(
        TX,
        RpcTransaction {
            hash: TX,
            block_hash: [HEAD as u8 | 0x80; 32],
            block_number: HEAD,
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
    );
    backend
}

fn call(backend: &InMemoryEvmRpcBackend, params: &str) -> String {
    let mut srv = EvmRpcServer::new(backend.clone(), ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByBlockHashAndIndex","params":{params}}}"#
    );
    srv.handle_http_body(body.as_bytes()).1
}

#[test]
fn byte_array_block_hash_matches_hex_string() {
    let state = backend();
    let hash = [HEAD as u8 | 0x80; 32];
    let hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let expected = call(&state, &format!(r#"["0x{hex}","0x0"]"#));
    assert!(expected.contains(r#""result":{"#), "{expected}");
    assert_eq!(call(&state, &format!(r#"[{hash:?},"0x0"]"#)), expected);
    // A short array is still invalid params, as on the single-hash methods.
    assert!(call(&state, &format!(r#"[{:?},"0x0"]"#, [0u8; 31])).contains(r#""code":-32602"#));
}
