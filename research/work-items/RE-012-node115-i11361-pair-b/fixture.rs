// Compile only the selected source slices and the real checkpoint codec.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
include!("selected.rs");

fn main() {
    // Keep W2's h=25 context. Block hashes, receipt and gas usage are synthetic.
    let mut input = vec![0; 32];
    input[31] = 25;
    let tx = StoredEvmTx {
        hash: [25; 32], from: [0xa1; 20], to: Some([0xe1; 20]), value: 0,
        gas: 200_000, gas_price: 430_000_000, nonce: 3, input, tx_type: 2,
        dynamic_fee: Some(DynamicFee {
            max_fee_per_gas: 530_000_000, max_priority_fee_per_gas: 70_000_000,
        }),
    };
    let mut store = EvmBlockStore::new();
    let empty = StoredEvmBlock {
        number: 0, hash: [0xa0; 32], parent_hash: [0; 32], timestamp: 0,
        is_big_block: false, gas_limit: 3_000_000, gas_used: 0, base_fee_per_gas: 0,
        transactions: vec![], receipts: vec![], system_transactions: vec![],
    };
    store.insert_block(empty.clone()).unwrap();
    store.insert_block(StoredEvmBlock {
        number: 25, hash: [0xb5; 32], parent_hash: [0xb4; 32],
        timestamp: 1_700_000_025, gas_used: 42_000, base_fee_per_gas: 360_000_000,
        transactions: vec![tx], receipts: vec![StoredEvmReceipt {
            status: 1, gas_used: 42_000, cumulative_gas_used: 42_000, logs: vec![],
        }],
        ..empty
    }).unwrap();
    if std::env::args().nth(1).unwrap() == "write" {
        fs::write("evm_blocks.bin", store.encode()).unwrap();
    } else {
        let bytes = fs::read("evm_blocks.bin").unwrap();
        let restored = EvmBlockStore::decode_canonical(&bytes).unwrap();
        assert_eq!(restored, store);
        assert!(EvmBlockStore::decode_canonical(&bytes[..bytes.len()-1]).is_err());
        assert!(EvmBlockStore::decode_canonical(&[bytes, vec![0]].concat()).is_err());
        store = restored;
    }
    let engine = Sample { evm_blocks: store };
    assert!(engine.evm_block_at(22).is_none());
    let mut transactions = BTreeMap::new();
    for block in engine.evm_blocks.blocks().values() {
        for (i, tx) in block.transactions.iter().enumerate() {
            transactions.insert(tx.hash, block.rpc_tx(i).unwrap());
        }
    }
    let mirror = Mirror { backend: Backend { transactions } };
    for text in ["0x19", "latest", "0x0", "pending"] {
        for full in [false, true] {
            let result = read(&engine, parse_number_text(text).unwrap(), full).unwrap();
            if text != "pending" {
                let height = if text == "0x0" { 0 } else { 25 };
                let rpc = engine.evm_block_at(height).unwrap().to_rpc_block();
                assert_eq!(result, mirror.format_block_json(&rpc, full));
            }
            println!("{text}\t{full}\t{result}");
        }
    }
}
