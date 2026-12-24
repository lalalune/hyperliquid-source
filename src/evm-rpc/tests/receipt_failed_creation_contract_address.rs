//! A failed contract-creation receipt (`status: "0x0"`, `to: null`) created no
//! contract, so `contractAddress` must be `null` rather than the would-be CREATE
//! address. A successful creation keeps the derived address.

use evm_rpc::{InMemoryEvmRpcBackend, RpcBlock, RpcReceipt, RpcTransaction};
use global_constants::ChainName;

fn creation_reply(status: u8) -> String {
    let tx_hash = [0x10; 32];
    let block_hash = [0x22; 32];
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 7,
        hash: block_hash,
        parent_hash: [0; 32],
        timestamp: 1_700_000_000,
        is_big_block: false,
        gas_limit: 30_000_000,
        gas_used: 0,
        base_fee_per_gas: 1,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![tx_hash],
        system_transactions: Vec::new(),
    });
    let receipt = RpcReceipt {
        tx_hash,
        block_hash,
        block_number: 7,
        tx_index: 0,
        status,
        gas_used: 21_000,
        blob_gas_price: None,
        cumulative_gas_used: 21_000,
        logs: Vec::new(),
        tx_type: 0,
    };
    let tx = RpcTransaction {
        hash: tx_hash,
        block_hash,
        block_number: 7,
        tx_index: 0,
        from: [0x5a; 20],
        to: None,
        value: 0,
        gas: 100_000,
        gas_price: 1_000_000_000,
        nonce: 7,
        input: Vec::new(),
        dynamic_fee: None,
        blob_count: None,
    };
    backend.insert_tx_and_receipt(tx, receipt.clone());
    backend.receipt_reply(&receipt).unwrap().unwrap()
}

#[test]
fn failed_creation_receipt_reports_null_contract_address() {
    let reply = creation_reply(0);
    assert!(reply.contains(r#""status":"0x0""#), "{reply}");
    assert!(reply.contains(r#""to":null"#), "{reply}");
    assert!(reply.contains(r#""contractAddress":null"#), "{reply}");
    assert!(
        !reply.contains("0xa4608f2c23258a2a2d6959ac608348b0acc6b48b"),
        "{reply}"
    );
}

#[test]
fn successful_creation_receipt_keeps_derived_contract_address() {
    let reply = creation_reply(1);
    assert!(reply.contains(r#""status":"0x1""#), "{reply}");
    assert!(
        reply.contains(r#""contractAddress":"0xa4608f2c23258a2a2d6959ac608348b0acc6b48b""#),
        "{reply}"
    );
}
