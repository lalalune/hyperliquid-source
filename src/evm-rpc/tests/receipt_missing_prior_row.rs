//! A block transaction without a stored receipt is skipped by
//! `eth_getBlockReceipts`, but it must not truncate the prior-receipt prefix
//! of the receipts after it: their `gasUsed` and first `logIndex` are derived
//! from the rows before them in block position. When the immediate
//! predecessor's receipt is the missing one, `gasUsed` falls back to the
//! stored value instead of charging the missing transaction's gas as well.

use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcLog, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

fn tx(index: u8) -> RpcTransaction {
    RpcTransaction {
        hash: [0x10 + index; 32],
        block_hash: [0xbb; 32],
        block_number: 7,
        tx_index: u64::from(index),
        from: [0x5a; 20],
        to: Some([0x33; 20]),
        value: 0,
        gas: 21_000,
        gas_price: 9,
        nonce: u64::from(index),
        input: Vec::new(),
        dynamic_fee: None,
        blob_count: None,
    }
}

fn receipt(index: u8, cumulative_gas_used: u64) -> RpcReceipt {
    RpcReceipt {
        tx_hash: [0x10 + index; 32],
        block_hash: [0xbb; 32],
        block_number: 7,
        tx_index: u64::from(index),
        status: 1,
        gas_used: 21_000,
        blob_gas_price: None,
        cumulative_gas_used,
        logs: vec![RpcLog {
            block_number: 7,
            block_hash: [0xbb; 32],
            tx_hash: Some([0x10 + index; 32]),
            tx_index: u64::from(index),
            log_index: 0,
            address: [0x44; 20],
            topics: Vec::new(),
            data: Vec::new(),
            block_timestamp: None,
            removed: false,
        }],
        tx_type: 0,
    }
}

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 7,
        hash: [0xbb; 32],
        parent_hash: [0; 32],
        timestamp: 0x6000_0000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 84_000,
        base_fee_per_gas: 7,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: (0..4).map(|i| [0x10 + i; 32]).collect(),
        system_transactions: Vec::new(),
    });
    // Transaction 1 has no stored receipt; 0, 2 and 3 do (21_000 gas each).
    backend.insert_tx_and_receipt(tx(0), receipt(0, 21_000));
    backend.transactions.insert(tx(1).hash, tx(1));
    backend.insert_tx_and_receipt(tx(2), receipt(2, 63_000));
    backend.insert_tx_and_receipt(tx(3), receipt(3, 84_000));
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0))
}

#[test]
fn receipts_after_a_missing_row_keep_their_gas_and_log_index() {
    let mut srv = server();
    let (_, reply) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["0x7"]}"#,
    );
    // Three stored receipts, each charged only its own 21_000 gas (0x5208),
    // never the missing transaction's gas on top.
    assert_eq!(reply.matches(r#""gasUsed":"0x5208""#).count(), 3, "{reply}");
    assert!(reply.contains(r#""cumulativeGasUsed":"0x14820""#), "{reply}");
    // Log indexes follow the stored prior rows: 0, 1, 2.
    for index in ["0x0", "0x1", "0x2"] {
        assert!(reply.contains(&format!(r#""logIndex":"{index}""#)), "{reply}");
    }

    // The single-receipt reply for transaction 3 (predecessor stored, gap
    // earlier in the block) derives the same values.
    let (_, single) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x1313131313131313131313131313131313131313131313131313131313131313"]}"#,
    );
    assert!(single.contains(r#""gasUsed":"0x5208""#), "{single}");
    assert!(single.contains(r#""logIndex":"0x2""#), "{single}");
}
