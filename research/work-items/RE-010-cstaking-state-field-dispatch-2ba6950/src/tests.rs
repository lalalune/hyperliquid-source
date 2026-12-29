use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 26] = [
    (b"stakes", Field::Stakes, 0),
    (b"allowed_validators", Field::AllowedValidators, 1),
    (b"allow_all_validators", Field::AllowAllValidators, 2),
    (b"broadcasters", Field::Broadcasters, 3),
    (b"validator_to_profile", Field::ValidatorToProfile, 4),
    (b"delegations", Field::Delegations, 5),
    (b"proposals", Field::Proposals, 6),
    (b"stakes_decay_bucket_guard", Field::StakesDecayBucketGuard, 7),
    (b"jailed_signers", Field::JailedSigners, 8),
    (b"jvt", Field::Jvt, 9),
    (b"jail_until", Field::JailUntil, 10),
    (b"signer_to_last_manual_unjail_time", Field::SignerToLastManualUnjailTime, 11),
    (b"retired_signers", Field::RetiredSigners, 12),
    (b"native_token_reserve", Field::NativeTokenReserve, 13),
    (b"stage_reward_bucket_guard", Field::StageRewardBucketGuard, 14),
    (b"validator_to_staged_rewards", Field::ValidatorToStagedRewards, 15),
    (b"distribute_reward_bucket_guard", Field::DistributeRewardBucketGuard, 16),
    (b"user_states", Field::UserStates, 17),
    (b"pending_withdrawals", Field::PendingWithdrawals, 18),
    (b"self_delegation_requirement", Field::SelfDelegationRequirement, 19),
    (b"disabled_validators", Field::DisabledValidators, 20),
    (b"disabled_node_ips", Field::DisabledNodeIps, 21),
    (b"validator_to_state", Field::ValidatorToState, 22),
    (b"lsc", Field::Lsc, 23),
    (b"gms", Field::Gms, 24),
    (b"vms", Field::Vms, 25),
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
    check(input, Field::Ignore, 26);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 34];
    for len in 0..=34 {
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
    ignored(b"allowedValidators");
    ignored(b"jail-until");
    ignored(b"STAKES");
    ignored(b"delegation");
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
