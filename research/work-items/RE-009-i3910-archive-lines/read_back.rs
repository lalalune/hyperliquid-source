//! Reopen the synthetic compact JSON with the independent archive reader's wire types.
use alloy_primitives::{Address, B256};
use node115_archive_block::{
    wire::{ReadPrecompileInput, ReadPrecompileResult, ReceiptWire, SealedBlockWire, SystemTxWire},
    EvmArchiveBlock, EvmBlockWire,
};
use serde_json::{from_str, Value};
use std::{fs, path::Path};
type Calls = Vec<(Address, Vec<(ReadPrecompileInput, ReadPrecompileResult)>)>;
type Body = EvmArchiveBlock<SealedBlockWire, ReceiptWire, SystemTxWire, Calls, Address>;

fn data(root: &Path, key: &str) -> String {
    let f = fs::read_to_string(root.join(format!("{key}.jsonl"))).unwrap();
    assert_eq!(f.lines().count(), 261);
    assert!(f.ends_with('\n'));
    f
}
fn main() {
    let path = std::env::args_os().nth(1).unwrap();
    let root = Path::new(&path);
    let height = data(root, "height");
    let indexed = data(root, "transaction");
    let daily = data(root, "clock");
    let numbered = data(root, "block");
    let mut count = 0;
    let mut filled = 0;
    for ((left, right), (a, b)) in height
        .lines()
        .zip(indexed.lines())
        .zip(daily.lines().zip(numbered.lines()))
    {
        let (hash, (), n): (B256, (), u64) = from_str(left).unwrap();
        let (key, (), position): (B256, (), Value) = from_str(right).unwrap();
        assert_eq!(hash, key);
        assert_eq!(position["blockNumber"], n);
        assert_eq!(position.as_object().unwrap().len(), 2);
        let (stamp, one): (String, Body) = from_str(a).unwrap();
        let ((), value, record): ((), u64, Body) = from_str(b).unwrap();
        assert_eq!(one, record);
        assert_eq!(stamp, "2025-12-31T23:59:59.999");
        assert_eq!(value, n);
        let EvmBlockWire::Reth115(block) = record.block;
        assert_eq!(block.header.hash, hash);
        assert_eq!(block.header.header.number, n);
        let i = if count < 256 {
            count
        } else {
            [3, 3, 2, 1, 0][count - 256]
        };
        assert_eq!(
            position["index"].as_u64(),
            Some(if i == 0 { 0 } else { 257 - i } as u64)
        );
        assert_eq!(record.receipts.len(), i % 6);
        assert!(record.system_txs.is_empty() && block.body.transactions.is_empty());
        assert_eq!(record.read_precompile_calls.len(), i % 4);
        assert_eq!(
            record.highest_precompile_address,
            (i % 2 == 1).then(|| Address::repeat_byte(14))
        );
        for (j, (address, items)) in record.read_precompile_calls.iter().enumerate() {
            assert_eq!(*address, Address::repeat_byte(20 + j as u8));
            assert_eq!(items.len(), (i + j) % 5);
            filled += items.len();
        }
        count += 1;
    }
    assert_eq!(count, 261);
    println!("reader verified {count} aligned records and {filled} supplied call results");
}
