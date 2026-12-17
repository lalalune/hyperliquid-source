use node115_archive_block::{EvmArchiveBlock, EvmBlockWire};

// Simple payload codecs isolate the archive envelope from the nested formats.
type Row = EvmArchiveBlock<u64, u8, u8, Vec<u8>, [u8; 20]>;
const BLOCK: &[u8] = b"\x81\xa7Reth115\x01";
const FIELDS: [(&[u8], &[u8]); 5] = [
    (b"block", BLOCK),
    (b"receipts", b"\x91\x02"),
    (b"system_txs", b"\x91\x03"),
    (b"read_precompile_calls", b"\x91\x04"),
    (b"highest_precompile_address", b"\xc0"),
];

fn map(fields: &[usize], binary: bool) -> Vec<u8> {
    let mut bytes = vec![0x80 | fields.len() as u8];
    for &field in fields {
        let (name, value) = FIELDS[field];
        if binary {
            bytes.extend([0xc4, name.len() as u8]);
        } else {
            bytes.push(0xa0 | name.len() as u8);
        }
        bytes.extend(name);
        bytes.extend(value);
    }
    bytes
}

#[test]
fn positional_fields_require_the_nil_slot() {
    let mut bytes = vec![0x95];
    for (_, value) in FIELDS {
        bytes.extend(value);
    }
    let row = Row::decode(&bytes).unwrap();
    assert_eq!(row.block, EvmBlockWire::Reth115(1));
    assert_eq!(row.receipts, [2]);
    assert_eq!(row.system_txs, [3]);
    assert_eq!(row.read_precompile_calls, [4]);
    assert_eq!(row.highest_precompile_address, None);
    for end in 0..bytes.len() {
        assert!(Row::decode(&bytes[..end]).is_err(), "truncation {end}");
    }
    for n in 0..5 {
        let mut short = vec![0x90 | n as u8];
        for (_, value) in &FIELDS[..n] {
            short.extend_from_slice(value);
        }
        assert!(Row::decode(&short).is_err(), "length {n}");
    }
    for header in [&[0xdc, 0, 5][..], &[0xdd, 0, 0, 0, 5]] {
        assert_eq!(Row::decode(&[header, &bytes[1..]].concat()).unwrap(), row);
    }
    bytes.push(0xc0);
    assert_eq!(Row::decode(&bytes).unwrap(), row);
    bytes[0] = 0x96;
    assert!(matches!(
        Row::decode(&bytes),
        Err(rmp_serde::decode::Error::LengthMismatch(5))
    ));
}

#[test]
fn map_requires_block_and_receipts_and_rejects_duplicates() {
    let full = map(&[0, 1, 2, 3, 4], false);
    for binary in [true, false] {
        assert_eq!(
            Row::decode(&map(&[4, 1, 3, 0, 2], binary)).unwrap(),
            Row::decode(&full).unwrap()
        );
        for absent in [vec![], vec![0], vec![1], vec![2, 3, 4]] {
            assert!(Row::decode(&map(&absent, binary)).is_err());
        }
        for tag in 0..5 {
            let input = map(&[0, 1, 2, 3, 4, tag], binary);
            let err = Row::decode(&input).unwrap_err();
            assert!(err.to_string().contains("duplicate field"));
        }
        let row = Row::decode(&map(&[1, 0], binary)).unwrap();
        assert!(row.system_txs.is_empty() && row.read_precompile_calls.is_empty());
        assert_eq!(row.highest_precompile_address, None);
    }
    for header in [&[0xde, 0, 5][..], &[0xdf, 0, 0, 0, 5]] {
        assert_eq!(
            Row::decode(&[header, &full[1..]].concat()).unwrap(),
            Row::decode(&full).unwrap()
        );
    }
}

#[test]
fn unknown_fields_consume_a_value_with_the_same_depth_budget() {
    let mut bytes = map(&[0, 1], false);
    bytes[0] = 0x83;
    bytes.extend(b"\xa6blockx");
    assert!(Row::decode(&bytes).is_err());
    bytes.extend([0x91; 30]);
    bytes.push(0xc0);
    assert!(Row::decode(&bytes).is_ok());
    bytes.insert(bytes.len() - 1, 0x91);
    assert!(matches!(
        Row::decode(&bytes),
        Err(rmp_serde::decode::Error::DepthLimitExceeded)
    ));
}

#[test]
fn block_variant_is_case_sensitive_and_uses_a_single_entry() {
    let bytes = map(&[0, 1], false);
    for pos in 0..7 {
        let mut changed = bytes.clone();
        changed[9 + pos] ^= 1;
        assert!(Row::decode(&changed).is_err());
    }
    let mut changed = bytes;
    changed[7] = 0x82;
    assert!(Row::decode(&changed).is_err());
}
