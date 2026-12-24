//! A failed contract creation creates no contract: its receipt must report
//! `"contractAddress":null` (with `"status":"0x0"`), while a successful
//! creation still reports the derived address.

use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

const HASH: [u8; 32] = [0x10; 32];
const QUERY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x1010101010101010101010101010101010101010101010101010101010101010"]}"#;

fn reply(status: u8) -> String {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 12,
        hash: [0xbb; 32],
        parent_hash: [0; 32],
        timestamp: 0x6000_0000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 53_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![HASH],
        system_transactions: Vec::new(),
    });
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: HASH,
            block_hash: [0xbb; 32],
            block_number: 12,
            tx_index: 0,
            from: [0x5a; 20],
            to: None,
            value: 0,
            gas: 100_000,
            gas_price: 9,
            nonce: 7,
            input: vec![0x60, 0x00],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash: HASH,
            block_hash: [0xbb; 32],
            block_number: 12,
            tx_index: 0,
            status,
            gas_used: 53_000,
            blob_gas_price: None,
            cumulative_gas_used: 53_000,
            logs: Vec::new(),
            tx_type: 0,
        },
    );
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    srv.handle_http_body(QUERY.as_bytes()).1
}

#[test]
fn failed_creation_reports_null_contract_address() {
    let failed = reply(0);
    assert!(failed.contains(r#""status":"0x0""#), "{failed}");
    assert!(failed.contains(r#""to":null"#), "{failed}");
    assert!(failed.contains(r#""contractAddress":null"#), "{failed}");
    // The successful creation keeps the derived address (sender 0x5a.., nonce 7).
    let ok = reply(1);
    assert!(
        ok.contains(r#""contractAddress":"0xa4608f2c23258a2a2d6959ac608348b0acc6b48b""#),
        "{ok}"
    );
}
