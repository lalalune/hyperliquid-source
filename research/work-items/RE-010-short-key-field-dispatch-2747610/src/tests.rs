use super::*;
use std::ptr::from_ref;

const CASES: [(&str, Field, u8); 21] = [
    ("nou", Field::Nou, 0),
    ("nqu", Field::Nqu, 1),
    ("fs", Field::Fs, 2),
    ("l", Field::L, 3),
    ("ndo", Field::Ndo, 4),
    ("mut", Field::Mut, 5),
    ("uoa", Field::Uoa, 6),
    ("mdo", Field::Mdo, 7),
    ("mdod", Field::Mdod, 8),
    ("mnd", Field::Mnd, 9),
    ("mao", Field::Mao, 10),
    ("mnao", Field::Mnao, 11),
    ("mnaq", Field::Mnaq, 12),
    ("den", Field::Den, 13),
    ("tem", Field::Tem, 14),
    ("dts", Field::Dts, 15),
    ("utd", Field::Utd, 16),
    ("tto", Field::Tto, 17),
    ("otq", Field::Otq, 18),
    ("ots", Field::Ots, 19),
    ("qts", Field::Qts, 20),
];

fn lookup(input: &str) -> (Field, u8) {
    for (name, field, code) in CASES {
        if input == name {
            return (field, code);
        }
    }
    (Field::Ignore, 21)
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
    check(input, Field::Ignore, 21);
}

#[test]
fn all_accepted_fields_and_aliases() {
    for (name, field, code) in CASES {
        check(name, field, code);
    }
}

#[test]
fn empty_through_one_past_the_table() {
    let text = "z".repeat(6);
    for len in 0..=6 {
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
    ignored("no");
    ignored("nq");
    ignored("mdo_");
    ignored("mna");
    ignored("qts1");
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
