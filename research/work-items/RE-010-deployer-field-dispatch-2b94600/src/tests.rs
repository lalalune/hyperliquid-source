use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 8] = [
    (b"name", Field::Name, 0),
    (b"full_name", Field::FullName, 1),
    (b"deployer", Field::Deployer, 2),
    (b"oracle_updater", Field::OracleUpdater, 3),
    (b"fee_recipient", Field::FeeRecipient, 4),
    (b"override_fee_recipient", Field::FeeRecipient, 4),
    (b"asset_to_oi_cap", Field::AssetToOiCap, 5),
    (b"sub_deployers", Field::SubDeployers, 6),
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
    check(input, Field::Ignore, 7);
}

#[test]
fn name() {
    check(b"name", Field::Name, 0);
}

#[test]
fn full_name() {
    check(b"full_name", Field::FullName, 1);
}

#[test]
fn deployer() {
    check(b"deployer", Field::Deployer, 2);
}

#[test]
fn oracle_updater() {
    check(b"oracle_updater", Field::OracleUpdater, 3);
}

#[test]
fn fee_recipient() {
    check(b"fee_recipient", Field::FeeRecipient, 4);
}

#[test]
fn override_fee_recipient() {
    check(b"override_fee_recipient", Field::FeeRecipient, 4);
}

#[test]
fn asset_to_oi_cap() {
    check(b"asset_to_oi_cap", Field::AssetToOiCap, 5);
}

#[test]
fn sub_deployers() {
    check(b"sub_deployers", Field::SubDeployers, 6);
}

#[test]
fn empty_through_one_past_the_table() {
    for fill in [b'n', b'f', b's', b'o', b'a', b'd', 0] {
        let bytes = [fill; 23];
        for len in 0..=23 {
            ignored(&bytes[..len]);
        }
    }
}

#[test]
fn length_13_first_byte_dispatch() {
    // Length 13 splits on byte 0 ('s' vs 'f') before comparing bytes 1..13.
    ignored(b"see_recipient");
    ignored(b"fub_deployers");
    for first in 0..=u8::MAX {
        let mut fee = *b"fee_recipient";
        fee[0] = first;
        if first == b'f' {
            check(&fee, Field::FeeRecipient, 4);
        } else {
            ignored(&fee);
        }
        let mut sub = *b"sub_deployers";
        sub[0] = first;
        if first == b's' {
            check(&sub, Field::SubDeployers, 6);
        } else {
            ignored(&sub);
        }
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
            let suffix = &name[cut..];
            if let Some(&(_, expected, code)) = CASES.iter().find(|&&(n, _, _)| n == suffix) {
                check(suffix, expected, code);
            } else {
                ignored(suffix);
            }
            let prefix = &name[..name.len() - cut];
            if let Some(&(_, expected, code)) = CASES.iter().find(|&&(n, _, _)| n == prefix) {
                check(prefix, expected, code);
            } else {
                ignored(prefix);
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
    // Nested valid names inside longer valid names only match when sliced exactly.
    check(&b"full_name"[5..], Field::Name, 0);
    check(&b"override_fee_recipient"[9..], Field::FeeRecipient, 4);
    check(&b"sub_deployers"[4..12], Field::Deployer, 2);
}

#[test]
fn no_case_folding_whitespace_or_aliases() {
    for (name, _, _) in CASES {
        ignored(&name.to_ascii_uppercase());
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
        ignored(&[name, b"\0"].concat());
    }
    ignored(b"fullName");
    ignored(b"oracleUpdater");
    ignored(b"feeRecipient");
    ignored(b"overrideFeeRecipient");
    ignored(b"assetToOiCap");
    ignored(b"subDeployers");
    ignored(b"fee-recipient");
    ignored(b"sub_deployer");
    ignored(b"deployers");
    ignored(b"names");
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
