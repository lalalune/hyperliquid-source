//! Transaction-index strings are read as #115's `0x26e6440` reads them. The
//! vectors are that function's string window interpreted over a fixed corpus
//! (research/work-items/RE-012-node115-tx-index-text).

use evm::SMALL_BLOCK_GAS_LIMIT;
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt, RpcTransaction,
};
use global_constants::ChainName;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-node115-tx-index-text/vectors.tsv");

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let (block_hash, tx_hash) = ([0xb1; 32], [0xc1; 32]);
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
        parent_hash: [0; 32],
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
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(16, 16, 10.0, 10.0))
}

/// Both methods over every vector: refused text is -32602, index 0 is the one
/// transaction of the block, any other index is null.
#[test]
fn index_replies_match_the_interpreted_115_decoder() {
    let mut srv = server();
    let hash = format!("0x{}", "b1".repeat(32));
    let mut wrong = Vec::new();
    let mut rows = 0;
    for line in VECTORS.lines() {
        let (text, expected) = line.split_once('\t').unwrap();
        for (method, block) in [
            ("eth_getTransactionByBlockNumberAndIndex", "0x1"),
            ("eth_getTransactionByBlockHashAndIndex", hash.as_str()),
        ] {
            let request =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{block}",{text}]}}"#);
            let (_, reply) = srv.handle_http_body(request.as_bytes());
            let as_expected = match expected {
                "err" => reply.contains("-32602"),
                "0" => reply.contains(&"c1".repeat(32)),
                _ => reply.contains(r#""result":null"#),
            };
            if !as_expected {
                wrong.push(format!("{method} {text}: #115 {expected}, got {reply}"));
            }
        }
        rows += 1;
    }
    assert_eq!(rows, 432);
    assert!(wrong.is_empty(), "{} replies differ:\n{}", wrong.len(), wrong.join("\n"));
}
