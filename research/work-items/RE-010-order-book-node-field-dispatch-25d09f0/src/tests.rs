use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 20] = [
    (b"p", Field::PrevKey, 0),
    (b"prev_key", Field::PrevKey, 0),
    (b"n", Field::NextKey, 1),
    (b"next_key", Field::NextKey, 1),
    (b"i", Field::IsPositionTpsl, 2),
    (b"is_position_tpsl", Field::IsPositionTpsl, 2),
    (b"r", Field::RestingSz, 3),
    (b"resting_sz", Field::RestingSz, 3),
    (b"O", Field::OrigSz, 4),
    (b"orig_sz", Field::OrigSz, 4),
    (b"P", Field::PriorityRate, 5),
    (b"priority_rate", Field::PriorityRate, 5),
    (b"u", Field::User, 6),
    (b"user", Field::User, 6),
    (b"t", Field::Tif, 7),
    (b"tif", Field::Tif, 7),
    (b"c", Field::Core, 8),
    (b"core", Field::Core, 8),
    (b"o", Field::Oid, 9),
    (b"oid", Field::Oid, 9),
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
    check(input, Field::Ignore, 10);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for &(name, expected, code) in &CASES {
        check(name, expected, code);
    }
}

#[test]
fn empty_through_one_past_max_len() {
    let bytes = [b'z'; 17];
    for len in 0..=17 {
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
    ignored(b"prevKey");
    ignored(b"orig-sz");
    ignored(b"isPositionTpsl");
    ignored(b"oids");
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
