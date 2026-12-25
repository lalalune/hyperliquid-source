//! Independent, hand-built MessagePack expectations for the #115 EvmBlocks writer.
#[path = "support/admission.rs"]
mod fixture;
mod support;

use alloy_primitives::{Address, B256, TxKind};
use node115_archive_block::{
    EvmBlockWire, checked::CheckedArchiveRow, transaction::TransactionWire, wire::*,
};
use support::bin;

fn key(out: &mut Vec<u8>, name: &str) {
    assert!(name.len() < 32);
    out.push(0xa0 | name.len() as u8);
    out.extend(name.as_bytes());
}

fn bytes(out: &mut Vec<u8>, name: &str, size: usize, value: u8) {
    key(out, name);
    out.extend(bin(size, value));
}

fn transaction(tag: &str) -> Vec<u8> {
    let mut out = vec![0x81];
    key(&mut out, tag);
    out.push(match tag {
        "Legacy" => 0x87,
        "Eip2930" => 0x88,
        "Eip1559" => 0x89,
        "Eip4844" => 0x8b,
        "Eip7702" => 0x8a,
        _ => unreachable!(),
    });
    bytes(&mut out, "chainId", 8, 1);
    bytes(&mut out, "nonce", 8, 2);
    if matches!(tag, "Legacy" | "Eip2930") {
        bytes(&mut out, "gasPrice", 16, 3);
        bytes(&mut out, "gas", 8, 4);
    } else {
        bytes(&mut out, "gas", 8, 4);
        bytes(&mut out, "maxFeePerGas", 16, 5);
        bytes(&mut out, "maxPriorityFeePerGas", 16, 6);
    }
    bytes(&mut out, "to", 20, 7);
    bytes(&mut out, "value", 32, 8);
    if tag != "Legacy" {
        key(&mut out, "accessList");
        out.push(0x90);
    }
    if tag == "Eip4844" {
        key(&mut out, "blobVersionedHashes");
        out.push(0x91);
        out.extend(bin(32, 9));
        bytes(&mut out, "maxFeePerBlobGas", 16, 10);
    }
    if tag == "Eip7702" {
        key(&mut out, "authorizationList");
        out.push(0x90);
    }
    bytes(&mut out, "input", 1, 11);
    out
}

fn named_row() -> Vec<u8> {
    let mut v = b"\x85\xa5block\x81\xa7Reth115\x82\xa6header\x82".to_vec();
    bytes(&mut v, "hash", 32, 0x42);
    key(&mut v, "header");
    v.push(0x8f);
    for (i, (name, size)) in [
        ("parentHash", 32),
        ("sha3Uncles", 32),
        ("miner", 20),
        ("stateRoot", 32),
        ("transactionsRoot", 32),
        ("receiptsRoot", 32),
        ("logsBloom", 256),
        ("difficulty", 32),
        ("number", 8),
        ("gasLimit", 8),
        ("gasUsed", 8),
        ("timestamp", 8),
        ("extraData", 0),
        ("mixHash", 32),
        ("nonce", 8),
    ]
    .into_iter()
    .enumerate()
    {
        bytes(&mut v, name, size, i as u8 + 1);
    }
    v.extend(b"\xa4body\x83\xactransactions\x91\x82\xa9signature\x93");
    v.extend(bin(32, 1));
    v.extend(bin(32, 2));
    v.extend(bin(8, 0));
    key(&mut v, "transaction");
    v.extend(transaction("Eip1559"));
    v.extend(b"\xa6ommers\x90\xabwithdrawals\xc0");
    v.extend(b"\xa8receipts\x91\x84\xa7tx_type\xa7Eip1559\xa7success\xc3");
    key(&mut v, "cumulative_gas_used");
    v.extend(b"\xcd\x01\x00\xa4logs\x91\x82");
    bytes(&mut v, "address", 20, 17);
    v.extend(b"\xa4data\x82\xa6topics\x91");
    v.extend(bin(32, 18));
    bytes(&mut v, "data", 2, 19);
    v.extend(b"\xaasystem_txs\x91\x83\xa2tx");
    v.extend(transaction("Legacy"));
    v.extend(b"\xa7receipt\xc0\xa4from\xc0");
    key(&mut v, "read_precompile_calls");
    v.extend([0x91, 0x92]);
    v.extend(bin(20, 20));
    v.extend([0x91, 0x92, 0x82]);
    bytes(&mut v, "input", 2, 21);
    v.extend(b"\xa9gas_limit\x7f\x81\xa2Ok\x82\xa8gas_used\x05");
    bytes(&mut v, "bytes", 3, 22);
    bytes(&mut v, "highest_precompile_address", 20, 23);
    v
}

#[test]
fn named_row_matches_every_byte_and_rejects_partial_values() {
    let row = ArchiveRow::decode(&support::archive()).unwrap();
    let expected = named_row();
    let encoded = row.encode_named().unwrap();
    assert_eq!(encoded, expected);
    assert_eq!(ArchiveRow::decode(&expected).unwrap(), row);
    assert_eq!(row.encode_named().unwrap(), expected);
    for n in 0..expected.len() {
        assert!(ArchiveRow::decode(&expected[..n]).is_err(), "prefix {n}");
    }
    let mut bad = expected;
    bad[9] = b'r';
    assert!(ArchiveRow::decode(&bad).is_err());
}

#[test]
fn every_transaction_variant_and_legacy_without_chain_id() {
    for tag in ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"] {
        let tx: TransactionWire = rmp_serde::from_slice(&support::transaction(tag)).unwrap();
        assert_eq!(rmp_serde::to_vec_named(&tx).unwrap(), transaction(tag));
        let roundtrip: TransactionWire = rmp_serde::from_slice(&transaction(tag)).unwrap();
        assert_eq!(roundtrip, tx);
    }
    let mut tx: TransactionWire = rmp_serde::from_slice(&support::transaction("Legacy")).unwrap();
    let TransactionWire::Legacy(legacy) = &mut tx else {
        unreachable!()
    };
    legacy.chain_id = None;
    legacy.to = TxKind::Create;
    let mut v = b"\x81\xa6Legacy\x86".to_vec();
    bytes(&mut v, "nonce", 8, 2);
    bytes(&mut v, "gasPrice", 16, 3);
    bytes(&mut v, "gas", 8, 4);
    v.extend(b"\xa2to\xc0");
    bytes(&mut v, "value", 32, 8);
    bytes(&mut v, "input", 1, 11);
    assert_eq!(rmp_serde::to_vec_named(&tx).unwrap(), v);
    assert_eq!(rmp_serde::from_slice::<TransactionWire>(&v).unwrap(), tx);
}

#[test]
fn authorization_parity_is_an_integer_in_both_input_shapes() {
    let mut compact = support::transaction("Eip7702");
    let mut named = transaction("Eip7702");
    // Replace the empty authorization list immediately before the input field.
    let list = compact.len() - 4;
    let pos = named.len() - 10;
    assert_eq!((compact[list], named[pos]), (0x90, 0x90));
    let mut array = vec![0x91, 0x96];
    let mut map = vec![0x91, 0x86];
    for (key, size, val) in [("chainId", 32, 1), ("address", 20, 3), ("nonce", 8, 4)] {
        array.extend(bin(size, val));
        bytes(&mut map, key, size, val);
    }
    key(&mut map, "yParity");
    let parity = pos + map.len();
    map.extend([0xcc, 255]);
    array.extend([0xcc, 255]);
    for (k, v) in [("r", 5), ("s", 6)] {
        array.extend(bin(32, v));
        bytes(&mut map, k, 32, v);
    }
    compact.splice(list..=list, array);
    named.splice(pos..=pos, map);
    let tx: TransactionWire = rmp_serde::from_slice(&compact).unwrap();
    assert_eq!(rmp_serde::to_vec_named(&tx).unwrap(), named);
    assert_eq!(
        rmp_serde::from_slice::<TransactionWire>(&named).unwrap(),
        tx
    );
    for valid in [&[0][..], &[1], &[127], &[0xcc, 128]] {
        let mut bytes = named.clone();
        bytes.splice(parity..parity + 2, valid.iter().copied());
        let tx: TransactionWire = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(rmp_serde::to_vec_named(&tx).unwrap(), bytes);
    }
    for invalid in [&[0xcd, 1, 0][..], &[0xc4, 1, 1], &[0xff]] {
        let mut wrong = named.clone();
        wrong.splice(parity..parity + 2, invalid.iter().copied());
        assert!(rmp_serde::from_slice::<TransactionWire>(&wrong).is_err());
    }
    named[parity - 7] = b'x';
    assert!(rmp_serde::from_slice::<TransactionWire>(&named).is_err());
}

#[test]
fn named_storage_preserves_hash_and_checked_admission() {
    for number in [0, 1, 127] {
        let source = fixture::empty_archive(number);
        let mut row = ArchiveRow::decode(&source).unwrap();
        let encoded = row.encode_named().unwrap();
        assert_eq!(
            CheckedArchiveRow::decode(&encoded).unwrap(),
            CheckedArchiveRow::decode(&source).unwrap()
        );
        let mut tail = Vec::new();
        key(&mut tail, "read_precompile_calls");
        tail.push(0x90);
        key(&mut tail, "highest_precompile_address");
        tail.push(0xc0);
        assert!(encoded.ends_with(&tail));
        let EvmBlockWire::Reth115(block) = &mut row.block;
        block.header.hash = B256::ZERO;
        let bad = row.encode_named().unwrap();
        assert_eq!(ArchiveRow::decode(&bad).unwrap(), row);
        assert!(CheckedArchiveRow::decode(&bad).is_err());
    }
}

#[test]
fn both_precompile_map_sizes_write_sorted_pairs() {
    for n in [1u8, 64, 65] {
        let mut calls = ReadPrecompileCalls::default();
        let mut expected = Vec::new();
        let seq = if n == 1 { vec![0x91] } else { vec![0xdc, 0, n] };
        expected.extend(&seq);
        for i in (0..n).rev() {
            let mut inner = UniqueMap::default();
            for gas_limit in (0..if i == 0 { n } else { 1 }).rev() {
                inner.0.insert(
                    ReadPrecompileInput {
                        input: Default::default(),
                        gas_limit: gas_limit.into(),
                    },
                    ReadPrecompileResult::Error,
                );
            }
            calls.0.insert(Address::repeat_byte(i), inner);
        }
        for i in 0..n {
            expected.push(0x92);
            expected.extend(bin(20, i));
            if i == 0 {
                expected.extend(&seq);
            } else {
                expected.push(0x91);
            }
            for gas in 0..if i == 0 { n } else { 1 } {
                expected.extend(b"\x92\x82\xa5input\xc4\x00\xa9gas_limit");
                expected.push(gas);
                expected.extend(b"\xa5Error");
            }
        }
        assert_eq!(rmp_serde::to_vec_named(&calls).unwrap(), expected);
        assert_eq!(
            rmp_serde::from_slice::<ReadPrecompileCalls>(&expected).unwrap(),
            calls
        );
    }
}

#[test]
fn nonempty_access_list_and_receipt_options_keep_their_wire_keys() {
    let mut compact = support::transaction("Eip2930");
    let mut named = transaction("Eip2930");
    let mut list = vec![0x91, 0x92];
    list.extend(bin(20, 0x1f));
    list.push(0x91);
    list.extend(bin(32, 0x2f));
    let mut expected = vec![0x91, 0x82];
    bytes(&mut expected, "address", 20, 0x1f);
    expected.extend(b"\xabstorageKeys\x91");
    expected.extend(bin(32, 0x2f));
    let index = compact.len() - 4;
    compact.splice(index..=index, list);
    let index = named.len() - 10;
    named.splice(index..=index, expected);
    let mut input = vec![0x93];
    input.extend(compact);
    input.extend(b"\x94\xa7Eip7702\xc2\x00\x90");
    input.extend(bin(20, 0x3f));
    let mut output = b"\x83\xa2tx".to_vec();
    output.extend(named);
    output.extend(b"\xa7receipt\x84\xa7tx_type\xa7Eip7702\xa7success\xc2");
    key(&mut output, "cumulative_gas_used");
    output.extend(b"\x00\xa4logs\x90");
    bytes(&mut output, "from", 20, 0x3f);
    let system: SystemTxWire = rmp_serde::from_slice(&input).unwrap();
    assert_eq!(rmp_serde::to_vec_named(&system).unwrap(), output);
    assert_eq!(
        rmp_serde::from_slice::<SystemTxWire>(&output).unwrap(),
        system
    );
}

#[test]
fn ommers_use_the_header_writer_and_withdrawals_use_fixed_width_quantities() {
    let mut compact = vec![0x93, 0x90, 0x91];
    let mut header = support::header();
    header.truncate(header.len() - 8);
    let mut expected = b"\x83\xactransactions\x90\xa6ommers\x91\xde\x00\x17".to_vec();
    // Reuse only the 15 mandatory fields of the hand-built named header.
    let named = named_row();
    let first = named
        .windows(11)
        .position(|w| w == b"\xaaparentHash")
        .unwrap();
    let end = named.windows(5).position(|w| w == b"\xa4body").unwrap();
    expected.extend(&named[first..end]);
    for (i, (name, size)) in [
        ("baseFeePerGas", 8),
        ("withdrawalsRoot", 32),
        ("blobGasUsed", 8),
        ("excessBlobGas", 8),
        ("parentBeaconBlockRoot", 32),
        ("requestsHash", 32),
        ("blockAccessListHash", 32),
        ("slotNumber", 8),
    ]
    .into_iter()
    .enumerate()
    {
        header.extend(bin(size, 16 + i as u8));
        bytes(&mut expected, name, size, 16 + i as u8);
    }
    compact.extend(header);
    compact.extend([0x91, 0x94]);
    expected.extend(b"\xabwithdrawals\x91\x84");
    for (i, (name, size)) in [
        ("index", 8),
        ("validatorIndex", 8),
        ("address", 20),
        ("amount", 8),
    ]
    .into_iter()
    .enumerate()
    {
        compact.extend(bin(size, 24 + i as u8));
        bytes(&mut expected, name, size, 24 + i as u8);
    }
    let body: BlockBodyWire = rmp_serde::from_slice(&compact).unwrap();
    assert_eq!(rmp_serde::to_vec_named(&body).unwrap(), expected);
    assert_eq!(
        rmp_serde::from_slice::<BlockBodyWire>(&expected).unwrap(),
        body
    );
}

#[test]
fn precompile_failures_are_bare_strings() {
    for (value, name) in [
        (ReadPrecompileResult::OutOfGas, "OutOfGas"),
        (ReadPrecompileResult::Error, "Error"),
        (ReadPrecompileResult::UnexpectedError, "UnexpectedError"),
    ] {
        let mut expected = Vec::new();
        key(&mut expected, name);
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), expected);
        assert_eq!(
            rmp_serde::from_slice::<ReadPrecompileResult>(&expected).unwrap(),
            value
        );
    }
}

#[test]
fn fixed_width_quantities_and_signature_scalars_are_big_endian() {
    use alloy_primitives::{Signature, U256};
    use node115_archive_block::transaction::TxLegacyWire;

    let signed = TransactionSignedWire {
        signature: Signature::new(U256::from(1), U256::from(0x0102), true),
        transaction: TransactionWire::Legacy(TxLegacyWire {
            chain_id: Some(0x0102_0304_0506_0708),
            nonce: u64::MAX,
            gas_price: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
            gas_limit: 256,
            to: TxKind::Create,
            value: U256::from(0x0102_0304),
            input: Default::default(),
        }),
    };
    let mut v = b"\x82\xa9signature\x93\xc4\x20".to_vec();
    v.extend([0; 31]);
    v.extend([1, 0xc4, 32]);
    v.extend([0; 30]);
    v.extend([1, 2, 0xc4, 8, 0, 0, 0, 0, 0, 0, 0, 1]);
    v.extend(b"\xabtransaction\x81\xa6Legacy\x87\xa7chainId\xc4\x08");
    v.extend(1..=8);
    bytes(&mut v, "nonce", 8, 0xff);
    v.extend(b"\xa8gasPrice\xc4\x10");
    v.extend((0..16).map(|i| i * 0x11));
    v.extend(b"\xa3gas\xc4\x08\x00\x00\x00\x00\x00\x00\x01\x00\xa2to\xc0");
    v.extend(b"\xa5value\xc4\x20");
    v.extend([0; 28]);
    v.extend([1, 2, 3, 4]);
    v.extend(b"\xa5input\xc4\x00");
    assert_eq!(rmp_serde::to_vec_named(&signed).unwrap(), v);
    assert_eq!(
        rmp_serde::from_slice::<TransactionSignedWire>(&v).unwrap(),
        signed
    );
}
