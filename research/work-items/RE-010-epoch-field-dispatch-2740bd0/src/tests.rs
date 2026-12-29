use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 6] = [
    (b"epoch_states", Field::EpochStates, 0),
    (b"active_epoch", Field::ActiveEpoch, 1),
    (b"cur_epoch_state", Field::CurEpochState, 2),
    (b"cur_epoch", Field::CurEpoch, 3),
    (b"epoch_duration_seconds", Field::EpochDurationSeconds, 4),
    (b"allowed_validators", Field::AllowedValidators, 5),
];

fn lookup(input: &[u8]) -> (Field, u8) {
    for (name, field, code) in CASES {
        if input == name {
            return (field, code);
        }
    }
    (Field::Ignore, 6)
}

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
    check(input, Field::Ignore, 6);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for (name, field, code) in CASES {
        check(name, field, code);
    }
}

#[test]
fn length_12_two_way_first_byte_split() {
    check(b"epoch_states", Field::EpochStates, 0);
    check(b"active_epoch", Field::ActiveEpoch, 1);
    ignored(b"xpoch_states");
    ignored(b"xctive_epoch");
}

#[test]
fn empty_through_one_past_the_table() {
    let bytes = [b'z'; 24];
    for len in 0..=24 {
        let (expected, code) = lookup(&bytes[..len]);
        check(&bytes[..len], expected, code);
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
                    let (expected, code) = lookup(&changed);
                    check(&changed, expected, code);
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
            let (exp_s, code_s) = lookup(suf);
            check(suf, exp_s, code_s);
            let pre = &name[..name.len() - cut];
            let (exp_p, code_p) = lookup(pre);
            check(pre, exp_p, code_p);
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
        let upper = name.to_ascii_uppercase();
        let (exp_u, code_u) = lookup(&upper);
        check(&upper, exp_u, code_u);
        let lower = name.to_ascii_lowercase();
        let (exp_l, code_l) = lookup(&lower);
        check(&lower, exp_l, code_l);
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
    }
    ignored(b"epochStates");
    ignored(b"active-epoch");
    ignored(b"curEpoch");
    ignored(b"allowed_validator");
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
