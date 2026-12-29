use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 19] = [
    (b"meta", Field::Meta, 0),
    (b"user_states", Field::UserStates, 1),
    (b"oracle", Field::Oracle, 2),
    (b"total_net_deposit", Field::TotalNetDeposit, 3),
    (b"total_non_bridge_deposit", Field::TotalNonBridgeDeposit, 4),
    (b"perform_auto_deleveraging", Field::PerformAutoDeleveraging, 5),
    (b"adl_shortfall_remaining", Field::AdlShortfallRemaining, 6),
    (b"bridge2_withdraw_fee", Field::Bridge2WithdrawFee, 7),
    (b"daily_exchange_scaled_and_raw_vlms", Field::DailyExchangeScaledAndRawVlms, 8),
    (b"halted_assets", Field::HaltedAssets, 9),
    (b"override_max_signed_distances_from_oracle", Field::OverrideMaxSignedDistancesFromOracle, 10),
    (b"max_withdraw_leverage", Field::MaxWithdrawLeverage, 11),
    (b"last_set_global_time", Field::LastSetGlobalTime, 12),
    (b"lnsgt", Field::Lnsgt, 13),
    (b"usdc_ntl_scale", Field::UsdcNtlScale, 14),
    (b"isolated_external", Field::IsolatedExternal, 15),
    (b"isolated_oracle", Field::IsolatedOracle, 16),
    (b"moh", Field::Moh, 17),
    (b"znfn", Field::Znfn, 18),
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
    check(input, Field::Ignore, 19);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 42];
    for len in 0..=42 {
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
    ignored(b"userStates");
    ignored(b"total-net-deposit");
    ignored(b"ORACLE");
    ignored(b"metas");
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
