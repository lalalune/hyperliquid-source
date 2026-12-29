use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 25] = [
    (b"parentHash", Field::ParentHash, 0),
    (b"ommersHash", Field::OmmersHash, 1),
    (b"sha3Uncles", Field::OmmersHash, 1),
    (b"beneficiary", Field::Beneficiary, 2),
    (b"miner", Field::Beneficiary, 2),
    (b"stateRoot", Field::StateRoot, 3),
    (b"transactionsRoot", Field::TransactionsRoot, 4),
    (b"receiptsRoot", Field::ReceiptsRoot, 5),
    (b"logsBloom", Field::LogsBloom, 6),
    (b"difficulty", Field::Difficulty, 7),
    (b"number", Field::Number, 8),
    (b"gasLimit", Field::GasLimit, 9),
    (b"gasUsed", Field::GasUsed, 10),
    (b"timestamp", Field::Timestamp, 11),
    (b"extraData", Field::ExtraData, 12),
    (b"mixHash", Field::MixHash, 13),
    (b"nonce", Field::Nonce, 14),
    (b"baseFeePerGas", Field::BaseFeePerGas, 15),
    (b"withdrawalsRoot", Field::WithdrawalsRoot, 16),
    (b"blobGasUsed", Field::BlobGasUsed, 17),
    (b"excessBlobGas", Field::ExcessBlobGas, 18),
    (b"parentBeaconBlockRoot", Field::ParentBeaconBlockRoot, 19),
    (b"requestsHash", Field::RequestsHash, 20),
    (b"blockAccessListHash", Field::BlockAccessListHash, 21),
    (b"slotNumber", Field::SlotNumber, 22),
];

fn check(input: &[u8], expected: Field, code: u8) {
    let result = target_fn(input);
    let FieldResult::Parsed(field) = &result else {
        panic!("unexpected opaque result for {input:?}");
    };
    assert_eq!(*field, expected, "input {input:?}");
    assert_eq!(*field as u8, code);
    assert_eq!(from_ref(field).addr() - from_ref(&result).addr(), 1);
    let tag = unsafe { *(from_ref(&result) as *const u8) };
    assert_eq!(tag, 9);
}

fn ignored(input: &[u8]) {
    check(input, Field::Ignore, 23);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 22];
    for len in 0..=22 {
        ignored(&bytes[..len]);
    }
}

#[test]
fn every_single_byte_substitution() {
    for &(name, _, _) in &CASES {
        let mut changed = name.to_vec();
        for (i, &original) in name.iter().enumerate() {
            for byte in 0..=u8::MAX {
                if byte != original {
                    changed[i] = byte;
                    if !CASES.iter().any(|&(cand, _, _)| cand == changed.as_slice()) {
                        ignored(&changed);
                    }
                }
            }
            changed[i] = original;
        }
    }
}

#[test]
fn proper_prefixes_and_suffixes() {
    for &(name, _, _) in &CASES {
        for cut in 1..=name.len() {
            let suf = &name[cut..];
            if !CASES.iter().any(|&(cand, _, _)| cand == suf) {
                ignored(suf);
            }
            let pre = &name[..name.len() - cut];
            if !CASES.iter().any(|&(cand, _, _)| cand == pre) {
                ignored(pre);
            }
        }
    }
}

#[test]
fn only_the_delimited_subslice_matches() {
    for &(name, expected, code) in &CASES {
        let mut bytes = vec![0xff];
        bytes.extend_from_slice(name);
        bytes.push(0);
        ignored(&bytes);
        ignored(&bytes[1..]);
        ignored(&bytes[..bytes.len() - 1]);
        check(&bytes[1..bytes.len() - 1], expected, code);
    }
}

#[test]
fn no_case_folding_whitespace_or_unknown_aliases() {
    for &(name, _, _) in &CASES {
        let upper = name.to_ascii_uppercase();
        if !CASES.iter().any(|&(cand, _, _)| cand == upper.as_slice()) {
            ignored(&upper);
        }
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
    }
    ignored(b"parent_hash");
    ignored(b"state_root");
    ignored(b"gas_limit");
    ignored(b"OMMERSHASH");
}

#[test]
fn long_lengths_with_valid_low_bytes() {
    for &(name, _, _) in &CASES {
        for extra in [256usize, 65536] {
            let mut padded = name.to_vec();
            padded.resize(name.len() + extra, 0);
            ignored(&padded);
        }
    }
}
