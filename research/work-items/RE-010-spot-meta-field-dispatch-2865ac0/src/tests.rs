use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 14] = [
    (b"spot_infos", Field::SpotInfos, 0),
    (b"token_infos", Field::TokenInfos, 1),
    (b"token_id_to_token", Field::TokenIdToToken, 2),
    (b"canonical_tokens2", Field::CanonicalTokens2, 3),
    (b"allow_duplicate_token_names", Field::AllowDuplicateTokenNames, 4),
    (b"token_to_approx_usdc_pxs", Field::TokenToApproxUsdcPxs, 5),
    (b"liquid_base_tokens", Field::LiquidBaseTokens, 6),
    (b"token_name_to_canonical_deployer", Field::TokenNameToCanonicalDeployer, 7),
    (b"token_to_first_time_enabled_as_quote", Field::TokenToFirstTimeEnabledAsQuote, 8),
    (b"liquid_quote_tokens", Field::LiquidQuoteTokens, 9),
    (b"quote_token_to_status", Field::QuoteTokenToStatus, 10),
    (b"outr", Field::Outr, 11),
    (b"ta2", Field::Ta2, 12),
    (b"dtl", Field::Dtl, 13),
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
    check(input, Field::Ignore, 14);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 37];
    for len in 0..=37 {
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
    ignored(b"spotInfos");
    ignored(b"token-infos");
    ignored(b"SPOT_INFOS");
    ignored(b"canonical_tokens");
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
