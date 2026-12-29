use super::*;
use std::ptr::from_ref;

const CASES: [(&str, Field, u8); 28] = [
    ("dp", Field::Dp, 0),
    ("du", Field::Du, 1),
    ("o", Field::O, 2),
    ("os", Field::Os, 3),
    ("pmmt", Field::Pmmt, 4),
    ("pmmu", Field::Pmmu, 5),
    ("enabled", Field::Enabled, 6),
    ("e", Field::Enabled, 6),
    ("pmv", Field::Pmv, 7),
    ("pma", Field::Pma, 8),
    ("reserves", Field::Reserves, 9),
    ("r", Field::Reserves, 9),
    ("usdt_usdc_px", Field::UsdtUsdcPx, 10),
    ("p", Field::UsdtUsdcPx, 10),
    ("enp", Field::Enp, 11),
    ("n", Field::Enp, 11),
    ("bl", Field::Bl, 12),
    ("b", Field::Bl, 12),
    ("bog", Field::Bog, 13),
    ("pmdl", Field::Pmdl, 14),
    ("pml", Field::Pml, 15),
    ("uobc", Field::Uobc, 16),
    ("ubgl", Field::Ubgl, 17),
    ("ubul", Field::Ubul, 18),
    ("bwo", Field::Bwo, 19),
    ("mbs", Field::Mbs, 20),
    ("user_to_state", Field::UserToState, 21),
    ("u", Field::UserToState, 21),
];

fn lookup(input: &str) -> (Field, u8) {
    for (name, field, code) in CASES {
        if input == name {
            return (field, code);
        }
    }
    (Field::Ignore, 22)
}

fn check(input: &str, expected: Field, code: u8) {
    let result = target_fn(input);
    let FieldResult::Parsed(field) = &result else {
        panic!("unexpected opaque result for {input:?}");
    };
    assert_eq!(*field, expected, "input {input:?}");
    assert_eq!(*field as u8, code);
    assert_eq!(from_ref(field).addr() - from_ref(&result).addr(), 1);
}

fn ignored(input: &str) {
    check(input, Field::Ignore, 22);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for (name, field, code) in CASES {
        check(name, field, code);
    }
}

#[test]
fn empty_through_one_past_the_table() {
    let text = "z".repeat(15);
    for len in 0..=15 {
        let (expected, code) = lookup(&text[..len]);
        check(&text[..len], expected, code);
    }
}

#[test]
fn every_single_ascii_byte_substitution() {
    for (name, _, _) in CASES {
        let mut changed = name.as_bytes().to_vec();
        for (i, &original) in name.as_bytes().iter().enumerate() {
            for byte in 0u8..=0x7f {
                if byte != original {
                    changed[i] = byte;
                    let s = std::str::from_utf8(&changed).unwrap();
                    let (expected, code) = lookup(s);
                    check(s, expected, code);
                }
            }
            changed[i] = original;
        }
    }
}

#[test]
fn multibyte_utf8_same_byte_lengths_ignored() {
    for s in ["é", "€", "🦀", "éa", "éé", "€a", "éééé", "🦀🦀🦀", "reservesé"] {
        ignored(s);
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
        let wrapped = format!("!{name}\0");
        ignored(&wrapped);
        ignored(&wrapped[1..]);
        ignored(&wrapped[..wrapped.len() - 1]);
        check(&wrapped[1..wrapped.len() - 1], expected, code);
    }
}

#[test]
fn no_case_folding_whitespace_or_aliases() {
    for (name, _, _) in CASES {
        let upper = name.to_ascii_uppercase();
        let (exp_u, code_u) = lookup(&upper);
        check(&upper, exp_u, code_u);
        ignored(&format!("{name} "));
        ignored(&format!(" {name}"));
    }
    ignored("reserve");
    ignored("usdtUsdcPx");
    ignored("userToState");
    ignored("enable");
}

#[test]
fn long_lengths_with_valid_low_bytes() {
    for (name, _, _) in CASES {
        for extra in [256, 65536] {
            let mut padded = String::from(name);
            padded.extend(std::iter::repeat('\0').take(extra));
            ignored(&padded);
        }
    }
}
