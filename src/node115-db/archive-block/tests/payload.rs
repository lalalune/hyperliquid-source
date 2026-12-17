mod support;

use alloy_primitives::{Address, B256, TxKind};
use node115_archive_block::{EvmBlockWire, transaction::TransactionWire, wire::*};
use rmp_serde::from_slice;
use support::*;

#[test]
fn typed_point_value_and_every_truncation() {
    let bytes = archive();
    let row = ArchiveRow::decode(&bytes).unwrap();
    let EvmBlockWire::Reth115(b) = row.block;
    assert_eq!(b.header.hash, B256::repeat_byte(0x42));
    assert_eq!(b.header.header.number, u64::from_be_bytes([9; 8]));
    assert_eq!(b.header.header.beneficiary, Address::repeat_byte(3));
    assert_eq!(b.header.header.slot_number, None);
    assert_eq!(
        b.body.transactions[0].signature.r().to_be_bytes::<32>(),
        [1; 32]
    );
    assert!(!b.body.transactions[0].signature.v());
    assert_eq!(b.body.withdrawals, None);
    let [r] = row.receipts.as_slice() else {
        panic!()
    };
    assert_eq!(r.tx_type, TxTypeWire::Eip1559);
    assert!(r.success);
    assert_eq!(r.cumulative_gas_used, 256);
    assert_eq!(r.logs[0].address, Address::repeat_byte(17));
    assert_eq!(r.logs[0].data.topics(), [B256::repeat_byte(18)]);
    assert_eq!(r.logs[0].data.data.as_ref(), [19; 2]);
    assert_eq!(row.system_txs[0].from, None);
    let calls = row
        .read_precompile_calls
        .0
        .get(&Address::repeat_byte(20))
        .unwrap();
    let key = ReadPrecompileInput {
        input: vec![21; 2].into(),
        gas_limit: 127,
    };
    assert_eq!(
        calls.0.get(&key).unwrap(),
        &ReadPrecompileResult::Ok {
            gas_used: 5,
            bytes: vec![22; 3].into()
        }
    );
    assert_eq!(
        row.highest_precompile_address,
        Some(Address::repeat_byte(23))
    );
    for i in 0..bytes.len() {
        assert!(ArchiveRow::decode(&bytes[..i]).is_err(), "prefix {i}");
    }
}

#[test]
fn hash_before_header_and_withdrawal_slot() {
    let mut missing = b"\x92".to_vec();
    missing.extend(header());
    missing.extend(bin(32, 1));
    assert!(from_slice::<SealedHeaderWire>(&missing).is_err());
    let mut bad = block(&[0x90]);
    let pos = bad.len() - 4;
    bad[pos] = 0x92;
    bad.pop();
    assert!(from_slice::<EvmBlockWire<SealedBlockWire>>(&bad).is_err());
    let mapped = b"\x82\xa6ommers\x90\xactransactions\x90";
    assert_eq!(
        from_slice::<BlockBodyWire>(mapped).unwrap().withdrawals,
        None
    );
    let mut body = vec![0x93, 0x90, 0x91];
    body.extend(header());
    body.extend([0x91, 0x94]);
    for width in [8, 8, 20, 8] {
        body.extend(bin(width, 1));
    }
    let body = from_slice::<BlockBodyWire>(&body).unwrap();
    assert_eq!(body.ommers.len(), 1);
    assert_eq!(
        body.withdrawals.unwrap()[0].address,
        Address::repeat_byte(1)
    );
}

#[test]
fn receipt_positions_required_and_type_checked() {
    let bytes = receipt();
    for (offset, new) in [(0, 0x93), (2, b'e'), (9, 1), (10, 0xc3), (16, 0x13)] {
        let mut bad = bytes.clone();
        bad[offset] = new;
        assert!(from_slice::<ReceiptWire>(&bad).is_err(), "{offset}");
    }
    let mut mapped =
        b"\x84\xa4logs\x90\xa7tx_type\xa6Legacy\xa7success\xc2\xb3cumulative_gas_used\xcf".to_vec();
    mapped.extend([255; 8]);
    assert_eq!(
        from_slice::<ReceiptWire>(&mapped)
            .unwrap()
            .cumulative_gas_used,
        u64::MAX
    );
    mapped[0] = 0x85;
    mapped.extend(b"\xa4logs\x90");
    assert!(from_slice::<ReceiptWire>(&mapped).is_err());
}

#[test]
fn nested_maps_and_pair_sequences_reject_duplicate_decoded_keys() {
    for outer in [0x81, 0x91] {
        for inner in [0x81, 0x91] {
            let mut v = vec![outer];
            let outer_entry = v.len();
            if outer == 0x91 {
                v.push(0x92);
            }
            v.extend(bin(20, 0));
            let n = v.len();
            v.push(inner);
            let inner_entry = v.len();
            if inner == 0x91 {
                v.push(0x92);
            }
            v.extend(b"\x92\xc4\x00\x05\xa5Error");
            let decoded = from_slice::<ReadPrecompileCalls>(&v).unwrap();
            assert_eq!(decoded.0.get(&Address::ZERO).unwrap().0.len(), 1);
            let mut duplicate = v.clone();
            duplicate[0] += 1;
            duplicate.extend_from_within(outer_entry..);
            assert!(
                from_slice::<ReadPrecompileCalls>(&duplicate)
                    .unwrap_err()
                    .to_string()
                    .contains("duplicate key")
            );
            v[n] += 1;
            v.extend_from_within(inner_entry..);
            let last = v.len() - 7;
            v.insert(last, 0xcc); // 5 encoded as uint8 instead of fixint
            assert!(
                from_slice::<ReadPrecompileCalls>(&v)
                    .unwrap_err()
                    .to_string()
                    .contains("duplicate key")
            );
        }
    }
    assert!(from_slice::<ReadPrecompileCalls>(&[0x91, 0x04]).is_err());
    for s in ["OutOfGas", "Error", "UnexpectedError"] {
        let mut v = vec![0xa0 + s.len() as u8];
        v.extend(s.as_bytes());
        assert!(from_slice::<ReadPrecompileResult>(&v).is_ok());
        v[1] = b'x';
        assert!(from_slice::<ReadPrecompileResult>(&v).is_err());
    }
}

#[test]
fn system_transaction_requires_a_receipt_position_and_defaults_sender() {
    let mut v = vec![0x91];
    v.extend(transaction("Eip7702"));
    assert!(from_slice::<SystemTxWire>(&v).is_err());
    v[0] = 0x92;
    v.push(0xc0);
    assert_eq!(from_slice::<SystemTxWire>(&v).unwrap().from, None);
    v.pop();
    v[0] = 0x93;
    v.extend(receipt());
    v.extend(bin(20, 19));
    let tx = from_slice::<SystemTxWire>(&v).unwrap();
    assert_eq!(tx.from, Some(Address::repeat_byte(19)));
    assert_eq!(tx.receipt.unwrap().tx_type, TxTypeWire::Eip1559);
}

#[test]
fn five_transaction_layouts_and_quantity_widths() {
    for name in ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"] {
        let v = transaction(name);
        let tx = from_slice::<TransactionWire>(&v).unwrap();
        let price = u128::from_be_bytes([3; 16]);
        let gas = u64::from_be_bytes([4; 8]);
        match tx {
            TransactionWire::Legacy(t) => {
                assert_eq!(t.gas_price, price);
                assert_eq!(t.gas_limit, gas);
                assert_eq!(t.to, TxKind::Call(Address::repeat_byte(7)));
            }
            TransactionWire::Eip2930(t) => {
                assert_eq!(t.gas_price, price);
                assert!(t.access_list.is_empty());
            }
            TransactionWire::Eip1559(t) => {
                assert_eq!(t.gas_limit, gas);
                assert_eq!(t.max_fee_per_gas, u128::from_be_bytes([5; 16]));
                assert_eq!(t.max_priority_fee_per_gas, u128::from_be_bytes([6; 16]));
            }
            TransactionWire::Eip4844(t) => {
                assert_eq!(t.blob_versioned_hashes, [B256::repeat_byte(9)]);
                assert_eq!(t.max_fee_per_blob_gas, u128::from_be_bytes([10; 16]));
            }
            TransactionWire::Eip7702(t) => assert!(t.authorization_list.is_empty()),
        }
        let mut bad = v;
        bad[2 + name.len()] -= 1;
        assert!(from_slice::<TransactionWire>(&bad).is_err());
    }
    let mut legacy = transaction("Legacy");
    legacy.splice(29..47, bin(17, 255));
    assert!(from_slice::<TransactionWire>(&legacy).is_err());
}

#[test]
fn legacy_map_alias_and_missing_price() {
    let mut tx = b"\x81\xa6Legacy\x85\xa8gasLimit".to_vec();
    tx.extend(bin(8, 4));
    tx.extend(b"\xa5nonce");
    tx.extend(bin(8, 2));
    tx.extend(b"\xa5input");
    tx.extend(bin(0, 0));
    tx.extend(b"\xa5value");
    tx.extend(bin(32, 8));
    tx.extend(b"\xa8gasPrice");
    tx.extend(bin(16, 255));
    let TransactionWire::Legacy(t) = from_slice::<TransactionWire>(&tx).unwrap() else {
        panic!()
    };
    assert_eq!(t.gas_limit, u64::from_be_bytes([4; 8]));
    assert_eq!(t.gas_price, u128::MAX);
    assert_eq!(t.chain_id, None);
    assert_eq!(t.to, TxKind::Create);
    let mut missing = tx.clone();
    missing[8] = 0x84;
    missing.truncate(missing.len() - 27);
    assert!(from_slice::<TransactionWire>(&missing).is_err());
    tx[8] = 0x86;
    tx.extend(b"\xa3gas");
    tx.extend(bin(8, 4));
    assert!(from_slice::<TransactionWire>(&tx).is_err());
}

#[test]
fn binary_signature_parity_and_address_boundaries() {
    let mut signed = vec![0x92, 0x93];
    signed.extend(bin(32, 1));
    signed.extend(bin(32, 2));
    signed.extend(bin(8, 0));
    let parity = signed.len() - 1;
    signed.extend(transaction("Eip2930"));
    signed[parity] = 1;
    assert!(
        from_slice::<TransactionSignedWire>(&signed)
            .unwrap()
            .signature
            .v()
    );
    signed[parity] = 2;
    assert!(from_slice::<TransactionSignedWire>(&signed).is_err());
    for size in [19, 21] {
        let mut row = archive();
        row.truncate(row.len() - 22);
        row.extend(bin(size, 1));
        assert!(ArchiveRow::decode(&row).is_err());
    }
}
