use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 12] = [
    (b"chainId", Field::ChainId, 0),
    (b"nonce", Field::Nonce, 1),
    (b"gasLimit", Field::GasLimit, 2),
    (b"gas", Field::GasLimit, 2),
    (b"maxFeePerGas", Field::MaxFeePerGas, 3),
    (b"maxPriorityFeePerGas", Field::MaxPriorityFeePerGas, 4),
    (b"to", Field::To, 5),
    (b"value", Field::Value, 6),
    (b"accessList", Field::AccessList, 7),
    (b"blobVersionedHashes", Field::BlobVersionedHashes, 8),
    (b"maxFeePerBlobGas", Field::MaxFeePerBlobGas, 9),
    (b"input", Field::Input, 10),
];

fn check(input: &[u8], expected: Field, code: u8) {
    let result = target_fn(input);
    let FieldResult::Parsed(field) = &result else {
        panic!("unexpected opaque result for {input:?}");
    };
    assert_eq!(*field, expected, "input {input:?}");
    assert_eq!(*field as u8, code);
    assert_eq!(from_ref(field).addr() - from_ref(&result).addr(), 1);
}

fn ignored(input: &[u8]) {
    check(input, Field::Ignore, 11);
}

#[test]
fn all_12_accepted_fields_and_gas_alias() {
    for (name, field, code) in CASES {
        check(name, field, code);
    }
}

#[test]
fn length_5_three_way_first_byte_split() {
    check(b"nonce", Field::Nonce, 1);
    check(b"value", Field::Value, 6);
    check(b"input", Field::Input, 10);
    ignored(b"xonce");
    ignored(b"xalue");
    ignored(b"xnput");
}

#[test]
fn empty_through_one_past_the_table() {
    let bytes = [b'z'; 22];
    for len in 0..=22 {
        ignored(&bytes[..len]);
    }
}

#[test]
fn every_single_byte_substitution() {
    for (name, _, _) in CASES {
        let mut changed = name.to_vec();
        for (i, &original) in name.iter().enumerate() {
            for byte in 0..=u8::MAX {
                if byte != original {
                    changed[i] = byte;
                    ignored(&changed);
                }
            }
            changed[i] = original;
        }
    }
}

#[test]
fn proper_prefixes_and_suffixes() {
    for (name, _, _) in CASES {
        for cut in 1..=name.len() {
            let suf = &name[cut..];
            let pre = &name[..name.len() - cut];
            if !CASES.iter().any(|(n, _, _)| *n == suf) {
                ignored(suf);
            }
            if !CASES.iter().any(|(n, _, _)| *n == pre) {
                ignored(pre);
            }
        }
    }
}

#[test]
fn only_the_delimited_subslice_matches() {
    for (name, expected, code) in CASES {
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
fn no_case_folding_whitespace_or_aliases() {
    for (name, _, _) in CASES {
        ignored(&name.to_ascii_uppercase());
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
    }
    ignored(b"chain_id");
    ignored(b"gas_limit");
    ignored(b"data");
    ignored(b"from");
}

#[test]
fn long_lengths_with_valid_low_bytes() {
    for (name, _, _) in CASES {
        for extra in [256, 65536] {
            let mut padded = name.to_vec();
            padded.resize(name.len() + extra, 0);
            ignored(&padded);
        }
    }
}
