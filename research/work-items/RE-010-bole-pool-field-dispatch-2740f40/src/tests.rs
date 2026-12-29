use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 28] = [
    (b"dp", Field::Dp, 0),
    (b"du", Field::Du, 1),
    (b"o", Field::O, 2),
    (b"os", Field::Os, 3),
    (b"pmmt", Field::Pmmt, 4),
    (b"pmmu", Field::Pmmu, 5),
    (b"e", Field::Enabled, 6),
    (b"enabled", Field::Enabled, 6),
    (b"pmv", Field::Pmv, 7),
    (b"pma", Field::Pma, 8),
    (b"r", Field::Reserves, 9),
    (b"reserves", Field::Reserves, 9),
    (b"p", Field::UsdtUsdcPx, 10),
    (b"usdt_usdc_px", Field::UsdtUsdcPx, 10),
    (b"n", Field::Enp, 11),
    (b"enp", Field::Enp, 11),
    (b"b", Field::Bl, 12),
    (b"bl", Field::Bl, 12),
    (b"bog", Field::Bog, 13),
    (b"pmdl", Field::Pmdl, 14),
    (b"pml", Field::Pml, 15),
    (b"uobc", Field::Uobc, 16),
    (b"ubgl", Field::Ubgl, 17),
    (b"ubul", Field::Ubul, 18),
    (b"bwo", Field::Bwo, 19),
    (b"mbs", Field::Mbs, 20),
    (b"u", Field::UserToState, 21),
    (b"user_to_state", Field::UserToState, 21),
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
    check(input, Field::Ignore, 22);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 14];
    for len in 0..=14 {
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
    ignored(b"reserve");
    ignored(b"usdtUsdcPx");
    ignored(b"user-to-state");
    ignored(b"enable");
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
