//! Deterministic inputs for the four typed lines, with caller-supplied hashes and values.
use super::*;
use std::mem::{offset_of, size_of};
fn tag(n: usize) -> u8 {
    [0, 1, 15, 16, 127, 128, 254, 255][n % 8]
}
pub fn key(n: usize) -> [u8; 32] {
    let mut out = [0; 32];
    for (i, x) in out.iter_mut().enumerate() {
        *x = (i as u8).wrapping_add(tag(n));
    }
    out
}
pub fn height(n: usize) -> u64 {
    [
        0,
        1,
        9,
        10,
        99,
        100,
        127,
        128,
        255,
        256,
        65535,
        65536,
        u32::MAX as u64,
        1u64 << 32,
        1u64 << 63,
        u64::MAX,
    ][n % 16]
}
fn header(n: usize) -> Header {
    let enabled = |slot: usize| n & (1 << slot) != 0;
    Header {
        parent_hash: Hex([1; 32]),
        ommers_hash: Hex([2; 32]),
        beneficiary: Hex([3; 20]),
        state_root: Hex([4; 32]),
        transactions_root: Hex([5; 32]),
        receipts_root: Hex([6; 32]),
        logs_bloom: Hex([7; 256]),
        difficulty: U256([n as u64, 0, 0, 0]),
        number: height(n),
        gas_limit: 30_000_000,
        gas_used: 0,
        timestamp: 50,
        extra_data: Blob(Bytes::from(vec![0, tag(n), 255])),
        mix_hash: Hex([8; 32]),
        nonce: Hex([9; 8]),
        base_fee_per_gas: enabled(0).then_some(height(n)),
        withdrawals_root: enabled(1).then_some(Hex([10; 32])),
        blob_gas_used: enabled(2).then_some(16),
        excess_blob_gas: enabled(3).then_some(17),
        parent_beacon_block_root: enabled(4).then_some(Hex([11; 32])),
        requests_hash: enabled(5).then_some(Hex([12; 32])),
        block_access_list_hash: enabled(6).then_some(Hex([13; 32])),
        slot_number: enabled(7).then_some(42),
    }
}
fn receipt(n: usize) -> Receipt {
    let kind = match n % 5 {
        0 => Type::Legacy,
        1 => Type::Eip2930,
        2 => Type::Eip1559,
        3 => Type::Eip4844,
        _ => Type::Eip7702,
    };
    Receipt {
        tx_type: kind,
        success: n % 2 == 0,
        cumulative_gas_used: Height(height(n)),
        logs: vec![],
    }
}
fn calls(n: usize) -> Calls {
    (0..n % 5)
        .map(|i| {
            let result = match i {
                0 => Output::Ok {
                    gas_used: Height(3),
                    bytes: Blob(Bytes::from_static(&[0x22, 0, 0xff])),
                },
                1 => Output::OutOfGas,
                2 => Output::Error,
                _ => Output::UnexpectedError,
            };
            (
                Input {
                    input: Blob(Bytes::from(vec![i as u8])),
                    gas_limit: Height(30),
                },
                result,
            )
        })
        .collect()
}
pub fn row(n: usize, large: bool) -> Row {
    let highest_precompile_address = (n % 2 == 1).then_some(Hex([14; 20]));
    let entries = (0..n % 4).map(|i| (Hex([20 + i as u8; 20]), calls(n + i)));
    let read_precompile_calls = if large {
        Responses::Large(entries.rev().collect())
    } else {
        Responses::Small(entries.collect())
    };
    let block = Block {
        header: header(n),
        hash: OnceCell::with_value(Hex(key(n))),
        transactions: vec![],
        ommers: vec![],
        withdrawals: if n % 2 == 0 { None } else { Some(vec![]) },
    };
    let receipts = List((0..n % 6).map(receipt).collect());
    Archive {
        block,
        receipts,
        system_txs: List(vec![]),
        read_precompile_calls,
        highest_precompile_address,
    }
}
pub fn layout() {
    assert_eq!(size_of::<Lookup>(), 16);
    assert_eq!(size_of::<Block<serde_json::Value>>(), 888);
    assert_eq!(offset_of!(Block<serde_json::Value>, hash), 0x300);
    assert_eq!(offset_of!(Block<serde_json::Value>, transactions), 0x330);
    assert_eq!(offset_of!(Row, receipts), 0x378);
    assert_eq!(offset_of!(Row, system_txs), 0x390);
    assert_eq!(offset_of!(Row, read_precompile_calls), 0x3a8);
    assert_eq!(offset_of!(Row, highest_precompile_address), 0x3c8);
    assert_eq!(size_of::<Receipt>(), 40);
    assert_eq!(size_of::<(Addr, Calls)>(), 48);
    assert_eq!(offset_of!(Header, number), 0x220);
    assert_eq!(offset_of!(Header, extra_data), 0x40);
    assert_eq!(size_of::<(Input, Output)>(), 88);
    assert_eq!(size_of::<Row>(), 992);
}
pub fn supplied_hash() {
    let mut x = row(0, false);
    x.block.hash.take();
    assert!(serde_json::to_vec(&x)
        .unwrap_err()
        .to_string()
        .contains("missing supplied block hash"));
}
