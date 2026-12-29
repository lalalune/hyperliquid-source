use super::*;
use std::ptr::from_ref;

const CASES: [(&str, Field, u8); 25] = [
    ("parentHash", Field::ParentHash, 0),
    ("ommersHash", Field::OmmersHash, 1),
    ("sha3Uncles", Field::OmmersHash, 1),
    ("miner", Field::Miner, 2),
    ("beneficiary", Field::Miner, 2),
    ("stateRoot", Field::StateRoot, 3),
    ("transactionsRoot", Field::TransactionsRoot, 4),
    ("receiptsRoot", Field::ReceiptsRoot, 5),
    ("logsBloom", Field::LogsBloom, 6),
    ("difficulty", Field::Difficulty, 7),
    ("number", Field::Number, 8),
    ("gasLimit", Field::GasLimit, 9),
    ("gasUsed", Field::GasUsed, 10),
    ("timestamp", Field::Timestamp, 11),
    ("extraData", Field::ExtraData, 12),
    ("mixHash", Field::MixHash, 13),
    ("nonce", Field::Nonce, 14),
    ("baseFeePerGas", Field::BaseFeePerGas, 15),
    ("withdrawalsRoot", Field::WithdrawalsRoot, 16),
    ("blobGasUsed", Field::BlobGasUsed, 17),
    ("excessBlobGas", Field::ExcessBlobGas, 18),
    ("parentBeaconBlockRoot", Field::ParentBeaconBlockRoot, 19),
    ("requestsHash", Field::RequestsHash, 20),
    ("blockAccessListHash", Field::BlockAccessListHash, 21),
    ("slotNumber", Field::SlotNumber, 22),
];

fn check(input: &str, expected: Field, code: u8) {
    let result = target_fn(input);
    let FieldResult::Parsed(field) = &result else {
        panic!("unexpected opaque result for {input:?}");
    };
    assert_eq!(*field, expected, "input {input:?}");
    assert_eq!(*field as u8, code);
    assert_eq!(from_ref(field).addr() - from_ref(&result).addr(), 1);
    let tag = unsafe { *(from_ref(&result) as *const u8) };
    assert_eq!(tag, 0);
}

fn ignored(input: &str) {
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
    let s = "z".repeat(22);
    for len in 0..=22 {
        ignored(&s[..len]);
    }
}

#[test]
fn every_single_ascii_byte_substitution() {
    for &(name, _, _) in &CASES {
        let orig = name.as_bytes();
        let mut buf = orig.to_vec();
        for (i, &b0) in orig.iter().enumerate() {
            for b in 0u8..=127u8 {
                if b == b0 {
                    continue;
                }
                buf[i] = b;
                let s = std::str::from_utf8(&buf).unwrap();
                if !CASES.iter().any(|&(cand, _, _)| cand == s) {
                    ignored(s);
                }
            }
            buf[i] = b0;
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
        let wrapped = format!("~{name}!");
        ignored(&wrapped);
        ignored(&wrapped[1..]);
        ignored(&wrapped[..wrapped.len() - 1]);
        check(&wrapped[1..wrapped.len() - 1], expected, code);
    }
}

#[test]
fn no_case_folding_whitespace_or_unknown_aliases() {
    for &(name, _, _) in &CASES {
        let upper = name.to_ascii_uppercase();
        if !CASES.iter().any(|&(cand, _, _)| cand == upper) {
            ignored(&upper);
        }
        ignored(&format!("{name} "));
        ignored(&format!(" {name}"));
        ignored(&format!("{name}\0"));
    }
    ignored("parent_hash");
    ignored("gas_limit");
    ignored("blockNumber");
    ignored("unclesHash");
}

#[test]
fn multibyte_utf8_rejected() {
    for &(name, _, _) in &CASES {
        ignored(&format!("{name}é"));
        ignored(&format!("é{name}"));
    }
    ignored("ééééé");
}

#[test]
fn long_lengths_with_valid_low_bytes() {
    for &(name, _, _) in &CASES {
        for extra in [256usize, 65536] {
            let mut padded = String::with_capacity(name.len() + extra);
            padded.push_str(name);
            padded.extend(std::iter::repeat('x').take(extra));
            ignored(&padded);
        }
    }
}
