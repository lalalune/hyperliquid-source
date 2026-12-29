use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 8] = [
    (b"rates", Field::Rates, 0),
    (b"tiers", Field::Tiers, 1),
    (b"referral_discount", Field::ReferralDiscount, 2),
    (b"referrer_keep", Field::ReferrerKeep, 3),
    (b"destination", Field::Destination, 4),
    (b"extra_destination_fractions", Field::ExtraDestinationFractions, 5),
    (b"stake_discount_tiers", Field::StakeDiscountTiers, 6),
    (b"weigh_spot_volume_double", Field::WeighSpotVolumeDouble, 7),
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
    check(input, Field::Ignore, 8);
}

#[test]
fn all_8_accepted_fields() {
    for (name, field, code) in CASES {
        check(name, field, code);
    }
}

#[test]
fn length_5_first_byte_split() {
    check(b"rates", Field::Rates, 0);
    check(b"tiers", Field::Tiers, 1);
    ignored(b"rites");
    ignored(b"tates");
    ignored(b"gates");
}

#[test]
fn empty_through_one_past_the_table() {
    let bytes = [b'r'; 29];
    for len in 0..=29 {
        ignored(&bytes[..len]);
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
            let suf = &name[cut..];
            let pre = &name[..name.len() - cut];
            if !CASES.iter().any(|(n, _, _)| *n == suf) {
                ignored(suf);
            }
            if !CASES.iter().any(|(n, _, _)| *n == pre) {
                ignored(pre);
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
}

#[test]
fn no_case_folding_whitespace_or_aliases() {
    for (name, _, _) in CASES {
        ignored(&name.to_ascii_uppercase());
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
    }
    ignored(b"rate");
    ignored(b"tier");
    ignored(b"referralDiscount");
    ignored(b"destinations");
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
