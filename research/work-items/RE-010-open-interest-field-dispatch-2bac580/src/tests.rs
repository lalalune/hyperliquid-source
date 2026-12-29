use super::*;
use std::ptr::from_ref;

const NAMES: [&[u8]; 4] = [
    b"asset_to_recent_oi",
    b"override_max_oi_per_second",
    b"reset_recent_oi_bucket_guard",
    b"assets_at_open_interest_cap",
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
    check(input, Field::Ignore, 4);
}

#[test]
fn asset_to_recent_oi() {
    check(NAMES[0], Field::AssetToRecentOi, 0);
}

#[test]
fn override_max_oi_per_second() {
    check(NAMES[1], Field::OverrideMaxOiPerSecond, 1);
}

#[test]
fn reset_recent_oi_bucket_guard() {
    check(NAMES[2], Field::ResetRecentOiBucketGuard, 2);
}

#[test]
fn assets_at_open_interest_cap() {
    check(NAMES[3], Field::AssetsAtOpenInterestCap, 3);
}

#[test]
fn empty_through_one_past_the_table() {
    let bytes = [b'a'; 30];
    for len in 0..=30 {
        ignored(&bytes[..len]);
    }
}

#[test]
fn every_single_byte_substitution() {
    for name in NAMES {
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
    for name in NAMES {
        for cut in 1..=name.len() {
            ignored(&name[cut..]);
            ignored(&name[..name.len() - cut]);
        }
    }
}

#[test]
fn only_the_delimited_subslice_matches() {
    for (code, name) in NAMES.iter().enumerate() {
        let mut bytes = vec![0xff];
        bytes.extend_from_slice(name);
        bytes.push(0);
        ignored(&bytes);
        ignored(&bytes[1..]);
        ignored(&bytes[..bytes.len() - 1]);
        let FieldResult::Parsed(field) = target_fn(&bytes[1..bytes.len() - 1]) else {
            panic!("unexpected opaque result");
        };
        assert_eq!(field as usize, code);
    }
}

#[test]
fn no_case_folding_whitespace_or_aliases() {
    for name in NAMES {
        ignored(&name.to_ascii_uppercase());
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
    }
    ignored(b"assetToRecentOi");
    ignored(b"assets_at_open_interest_caps");
    ignored(b"override-max-oi-per-second");
    ignored(b"reset_recent_oi_bucket_guards");
}

#[test]
fn long_lengths_with_valid_low_bytes() {
    for name in NAMES {
        for extra in [256, 65536] {
            let mut padded = name.to_vec();
            padded.resize(name.len() + extra, 0);
            ignored(&padded);
        }
    }
}
