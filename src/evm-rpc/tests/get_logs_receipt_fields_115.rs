//! `eth_getLogs` must report the same log-object fields as the receipt reply for the same
//! stored data. A receipt's stored logs carry placeholder locator fields (the receipt reply
//! rebuilds them in `receipt_rpc_logs`); the copies scanned by `eth_getLogs` therefore have to
//! be stamped from the receipt metadata on insert, and the scanned block's header hash wins
//! over a stale stored `blockHash`.

use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcLog, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

fn placeholder_log(address: u8, data: u8) -> RpcLog {
    RpcLog {
        block_number: 0xdead,
        block_hash: [0xee; 32],
        tx_hash: None,
        tx_index: 0xdead,
        log_index: 0xdead,
        address: [address; 20],
        topics: vec![[0x71; 32]],
        data: vec![data],
        block_timestamp: None,
        removed: true,
    }
}

fn tx(hash: [u8; 32], tx_index: u64) -> RpcTransaction {
    RpcTransaction {
        hash,
        block_hash: [0x55; 32],
        block_number: 7,
        tx_index,
        from: [0x11; 20],
        to: Some([0x22; 20]),
        value: 0,
        gas: 21_000,
        gas_price: 1_000_000_000,
        nonce: tx_index,
        input: Vec::new(),
        dynamic_fee: None,
        blob_count: None,
    }
}

fn receipt(hash: [u8; 32], tx_index: u64, logs: Vec<RpcLog>) -> RpcReceipt {
    RpcReceipt {
        tx_hash: hash,
        // Stale on purpose: the containing block's header hash is 0x55..55.
        block_hash: [0xee; 32],
        block_number: 7,
        tx_index,
        status: 1,
        gas_used: 21_000,
        blob_gas_price: None,
        cumulative_gas_used: 21_000 * (tx_index + 1),
        logs,
        tx_type: 0,
    }
}

#[test]
fn get_logs_fields_match_the_receipt_reply() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let (hash_a, hash_b) = ([0xa1; 32], [0xb2; 32]);
    backend.insert_block(RpcBlock {
        number: 7,
        hash: [0x55; 32],
        parent_hash: [0; 32],
        timestamp: 0x6553_f107,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![hash_a, hash_b],
        system_transactions: Vec::new(),
    });
    backend.insert_tx_and_receipt(
        tx(hash_a, 0),
        receipt(hash_a, 0, vec![placeholder_log(0xc1, 0x01), placeholder_log(0xc2, 0x02)]),
    );
    backend.insert_tx_and_receipt(tx(hash_b, 1), receipt(hash_b, 1, vec![placeholder_log(0xc3, 0x03)]));

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    let (_, reply) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x7","toBlock":"0x7"}]}"#,
    );
    let log = |address: &str, data: &str, tx_hash: &str, tx_index: u64, log_index: u64| {
        format!(
            r#"{{"address":"0x{}","topics":["0x{}"],"data":"0x{data}","blockHash":"0x{}","blockNumber":"0x7","blockTimestamp":"0x6553f107","transactionHash":"0x{}","transactionIndex":"{tx_index:#x}","logIndex":"{log_index:#x}","removed":false}}"#,
            address.repeat(20),
            "71".repeat(32),
            "55".repeat(32),
            tx_hash.repeat(32),
        )
    };
    let want = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":[{},{},{}]}}"#,
        log("c1", "01", "a1", 0, 0),
        log("c2", "02", "a1", 0, 1),
        log("c3", "03", "b2", 1, 2),
    );
    assert_eq!(reply, want);

    // The second transaction's receipt reply agrees on its log's fields.
    let (_, receipt_reply) = srv.handle_http_body(
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionReceipt","params":["0x{}"]}}"#,
            "b2".repeat(32)
        )
        .as_bytes(),
    );
    for field in [
        format!(r#""transactionHash":"0x{}""#, "b2".repeat(32)),
        r#""transactionIndex":"0x1""#.to_owned(),
        r#""logIndex":"0x2""#.to_owned(),
        r#""blockTimestamp":"0x6553f107""#.to_owned(),
    ] {
        assert!(receipt_reply.contains(&field), "missing {field} in {receipt_reply}");
    }
}
