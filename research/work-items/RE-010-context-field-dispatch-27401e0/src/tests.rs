use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 15] = [
    (b"hardfork_height", Field::HardforkHeight, 0),
    (b"initial_height", Field::HardforkHeight, 0),
    (b"hardfork", Field::Hardfork, 1),
    (b"height", Field::Height, 2),
    (b"tx_index", Field::TxIndex, 3),
    (b"round", Field::Round, 4),
    (b"consensus_round", Field::Round, 4),
    (b"time", Field::Time, 5),
    (b"prev_time", Field::PrevTime, 6),
    (b"next_oid", Field::NextOid, 7),
    (b"next_lid", Field::NextLid, 8),
    (b"next_twap_id", Field::NextTwapId, 9),
    (b"system_nonce", Field::SystemNonce, 10),
    (b"use_system_nonce", Field::UseSystemNonce, 11),
    (b"mac", Field::Mac, 12),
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
    check(input, Field::Ignore, 13);
}

#[test]
fn all_15_accepted_names_and_aliases() {
    for (name, field, code) in CASES {
        check(name, field, code);
    }
}

#[test]
fn length_8_first_and_sixth_byte_splits() {
    check(b"hardfork", Field::Hardfork, 1);
    check(b"tx_index", Field::TxIndex, 3);
    check(b"next_oid", Field::NextOid, 7);
    check(b"next_lid", Field::NextLid, 8);
    ignored(b"next_xid");
    ignored(b"next_old");
    ignored(b"next_oxd");
    ignored(b"xardfork");
}

#[test]
fn length_12_and_15_first_byte_splits() {
    check(b"next_twap_id", Field::NextTwapId, 9);
    check(b"system_nonce", Field::SystemNonce, 10);
    check(b"hardfork_height", Field::HardforkHeight, 0);
    check(b"consensus_round", Field::Round, 4);
    ignored(b"xext_twap_id");
    ignored(b"xystem_nonce");
    ignored(b"xonsensus_round");
}

#[test]
fn empty_through_one_past_the_table() {
    let bytes = [b'z'; 18];
    for len in 0..=18 {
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
                    // Skip the sole 1-byte Hamming neighbor pair next_oid <-> next_lid
                    if changed.as_slice() == b"next_oid" || changed.as_slice() == b"next_lid" {
                        continue;
                    }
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
    ignored(b"txIndex");
    ignored(b"prevTime");
    ignored(b"nextOid");
    ignored(b"next_id");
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
