use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 15] = [
    (b"eth_id_to_deposit_votes", Field::EthIdToDepositVotes, 0),
    (b"finished_deposits_data", Field::FinishedDepositsData, 1),
    (b"dvp", Field::Dvp, 2),
    (b"dvpd", Field::Dvpd, 3),
    (b"dvs", Field::Dvs, 4),
    (b"lfd", Field::Lfd, 5),
    (b"withdrawal_signatures", Field::WithdrawalSignatures, 6),
    (b"withdrawal_finalized_votes", Field::WithdrawalFinalizedVotes, 7),
    (b"finished_withdrawal_to_time", Field::FinishedWithdrawalToTime, 8),
    (b"validator_set_signatures", Field::ValidatorSetSignatures, 9),
    (b"validator_set_finalized_votes", Field::ValidatorSetFinalizedVotes, 10),
    (b"bal", Field::Bal, 11),
    (b"last_pruned_deposit_block_number", Field::LastPrunedDepositBlockNumber, 12),
    (b"oaw", Field::Oaw, 13),
    (b"r", Field::R, 14),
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
    check(input, Field::Ignore, 15);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 33];
    for len in 0..=33 {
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
    ignored(b"dvps");
    ignored(b"finishedDepositsData");
    ignored(b"withdrawal-signatures");
    ignored(b"BAL");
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
