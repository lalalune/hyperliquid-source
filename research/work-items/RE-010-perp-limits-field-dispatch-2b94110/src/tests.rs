use super::*;
use std::ptr::from_ref;

const NAMES: [&[u8]; 6] = [
    b"total_oi_cap2",
    b"oi_sz_cap_per_perp",
    b"max_transfer_ntl2",
    b"max_under_initial_margin_transfer_ntl2",
    b"daily_px_range",
    b"max_n_users_with_positions",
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
    check(input, Field::Ignore, 6);
}

#[test]
fn total_oi_cap2() {
    check(NAMES[0], Field::TotalOiCap2, 0);
}

#[test]
fn oi_sz_cap_per_perp() {
    check(NAMES[1], Field::OiSzCapPerPerp, 1);
}

#[test]
fn max_transfer_ntl2() {
    check(NAMES[2], Field::MaxTransferNtl2, 2);
}

#[test]
fn max_under_initial_margin_transfer_ntl2() {
    check(NAMES[3], Field::MaxUnderInitialMarginTransferNtl2, 3);
}

#[test]
fn daily_px_range() {
    check(NAMES[4], Field::DailyPxRange, 4);
}

#[test]
fn max_n_users_with_positions() {
    check(NAMES[5], Field::MaxNUsersWithPositions, 5);
}

#[test]
fn empty_through_one_past_the_table() {
    let bytes = [b't'; 40];
    for len in 0..=40 {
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
    ignored(b"total_oi_cap");
    ignored(b"max_transfer_ntl");
    ignored(b"dailyPxRange");
    ignored(b"max_n_users_with_position");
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
