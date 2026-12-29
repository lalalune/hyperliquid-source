use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 15] = [
    (b"T", Field::LastIndexUpdateTime, 0),
    (b"last_index_update_time", Field::LastIndexUpdateTime, 0),
    (b"t", Field::Token, 1),
    (b"P", Field::P, 2),
    (b"pc", Field::Pc, 3),
    (b"M", Field::M, 4),
    (b"m", Field::SmallM, 5),
    (b"l", Field::LegToState, 6),
    (b"leg_to_state", Field::LegToState, 6),
    (b"y", Field::YearlyRateCurve, 7),
    (b"yearly_rate_curve", Field::YearlyRateCurve, 7),
    (b"o", Field::OraclePx, 8),
    (b"oracle_px", Field::OraclePx, 8),
    (b"v", Field::Ltv, 9),
    (b"ltv", Field::Ltv, 9),
];

fn lookup(input: &[u8]) -> (Field, u8) {
    CASES
        .iter()
        .find(|&&(name, _, _)| name == input)
        .map_or((Field::Ignore, 10), |&(_, field, code)| (field, code))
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
    check(input, Field::Ignore, 10);
}

#[test]
fn short_t_upper() {
    check(b"T", Field::LastIndexUpdateTime, 0);
}

#[test]
fn last_index_update_time() {
    check(b"last_index_update_time", Field::LastIndexUpdateTime, 0);
}

#[test]
fn short_t_lower() {
    check(b"t", Field::Token, 1);
}

#[test]
fn short_p_upper() {
    check(b"P", Field::P, 2);
}

#[test]
fn pc() {
    check(b"pc", Field::Pc, 3);
}

#[test]
fn short_m_upper() {
    check(b"M", Field::M, 4);
}

#[test]
fn short_m_lower() {
    check(b"m", Field::SmallM, 5);
}

#[test]
fn short_l_lower() {
    check(b"l", Field::LegToState, 6);
}

#[test]
fn leg_to_state() {
    check(b"leg_to_state", Field::LegToState, 6);
}

#[test]
fn short_y_lower() {
    check(b"y", Field::YearlyRateCurve, 7);
}

#[test]
fn yearly_rate_curve() {
    check(b"yearly_rate_curve", Field::YearlyRateCurve, 7);
}

#[test]
fn short_o_lower() {
    check(b"o", Field::OraclePx, 8);
}

#[test]
fn oracle_px() {
    check(b"oracle_px", Field::OraclePx, 8);
}

#[test]
fn short_v_lower() {
    check(b"v", Field::Ltv, 9);
}

#[test]
fn ltv() {
    check(b"ltv", Field::Ltv, 9);
}

#[test]
fn all_256_one_byte_inputs() {
    let mut accepted = 0usize;
    for byte in 0..=u8::MAX {
        let input = [byte];
        let (expected, code) = lookup(&input);
        check(&input, expected, code);
        if expected != Field::Ignore {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 9);
}

#[test]
fn empty_through_one_past_the_table() {
    for fill in [b'x', b'z', b'a', b'L', 0] {
        let bytes = [fill; 23];
        for len in 0..=23 {
            ignored(&bytes[..len]);
        }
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
                    if name.len() > 1 {
                        assert_eq!(expected, Field::Ignore);
                    }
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
            let suffix = &name[cut..];
            let (exp_s, code_s) = lookup(suffix);
            check(suffix, exp_s, code_s);
            let prefix = &name[..name.len() - cut];
            let (exp_p, code_p) = lookup(prefix);
            check(prefix, exp_p, code_p);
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
        ignored(&[name, b" "].concat());
        ignored(&[b" " as &[u8], name].concat());
        ignored(&[name, b"\0"].concat());
        if name.len() > 1 {
            ignored(&name.to_ascii_uppercase());
        }
    }
    for rejected in [
        &b"p"[..],
        b"L",
        b"Y",
        b"O",
        b"V",
        b"PC",
        b"Pc",
        b"pC",
        b"LTV",
        b"lastIndexUpdateTime",
        b"legToState",
        b"yearlyRateCurve",
        b"oraclePx",
        b"oracle-px",
        b"leg-to-state",
        b"ltvs",
    ] {
        ignored(rejected);
    }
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
