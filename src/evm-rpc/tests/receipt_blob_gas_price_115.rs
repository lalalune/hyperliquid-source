//! A stored blob receipt row may carry `blob_gas_price`, but #115 receipt replies never
//! carry `blobGasPrice`: the assembler `0x171f7e0` passes the builder a zeroed blob-price
//! `Option` (`0x171fa5f..0x171fa6f`), so `0x16c1978` always stores `None` and the writer
//! skips the key at `0x299de29` (see `RpcReceipt::blob_gas_price`). The derived
//! `blobGasUsed` must still be emitted.

use evm_rpc::{
    DynamicFee, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

#[test]
fn stored_blob_gas_price_never_reaches_receipt_replies() {
    let tx_hash = [0x10; 32];
    let block_hash = [0xbb; 32];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 7,
        hash: block_hash,
        parent_hash: [0; 32],
        timestamp: 1_700_000_007,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 21_000,
        base_fee_per_gas: 1,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![tx_hash],
        system_transactions: Vec::new(),
    });
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash,
            block_number: 7,
            tx_index: 0,
            from: [0x5a; 20],
            to: Some([0x33; 20]),
            value: 0,
            gas: 100_000,
            gas_price: 1_000_000_000,
            nonce: 0,
            input: Vec::new(),
            dynamic_fee: Some(DynamicFee {
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
            }),
            blob_count: Some(2),
        },
        RpcReceipt {
            tx_hash,
            block_hash,
            block_number: 7,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: Some(0x1234),
            cumulative_gas_used: 21_000,
            logs: Vec::new(),
            tx_type: 3,
        },
    );
    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    for body in [
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["0x1010101010101010101010101010101010101010101010101010101010101010"]}"#
            .as_slice(),
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["0x7"]}"#.as_slice(),
    ] {
        let (_, reply) = srv.handle_http_body(body);
        assert!(reply.contains(r#""type":"0x3""#), "{reply}");
        assert!(reply.contains(r#""blobGasUsed":"0x40000""#), "{reply}");
        assert!(!reply.contains("blobGasPrice"), "{reply}");
    }
}
