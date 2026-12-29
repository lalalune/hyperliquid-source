use super::*;
use std::ptr::from_ref;

const CASES: [(&[u8], Field, u8); 9] = [
    (b"asset_to_premiums", Field::AssetToPremiums, 0),
    (b"override_impact_usd", Field::OverrideImpactUsd, 1),
    (b"default_clamp", Field::DefaultClamp, 2),
    (b"default_impact_usd", Field::DefaultImpactUsd, 3),
    (b"hl_only_perps", Field::HlOnlyPerps, 4),
    (b"use_binance_formula", Field::UseBinanceFormula, 5),
    (b"perp_to_funding_multiplier", Field::PerpToFundingMultiplier, 6),
    (b"perp_to_funding_interest_rate", Field::PerpToFundingInterestRate, 7),
    (b"perp_to_funding_clamp", Field::PerpToFundingClamp, 8),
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
    check(input, Field::Ignore, 9);
}

#[test]
fn asset_to_premiums() {
    check(b"asset_to_premiums", Field::AssetToPremiums, 0);
}

#[test]
fn override_impact_usd() {
    check(b"override_impact_usd", Field::OverrideImpactUsd, 1);
}

#[test]
fn default_clamp() {
    check(b"default_clamp", Field::DefaultClamp, 2);
}

#[test]
fn default_impact_usd() {
    check(b"default_impact_usd", Field::DefaultImpactUsd, 3);
}

#[test]
fn hl_only_perps() {
    check(b"hl_only_perps", Field::HlOnlyPerps, 4);
}

#[test]
fn use_binance_formula() {
    check(b"use_binance_formula", Field::UseBinanceFormula, 5);
}

#[test]
fn perp_to_funding_multiplier() {
    check(b"perp_to_funding_multiplier", Field::PerpToFundingMultiplier, 6);
}

#[test]
fn perp_to_funding_interest_rate() {
    check(b"perp_to_funding_interest_rate", Field::PerpToFundingInterestRate, 7);
}

#[test]
fn perp_to_funding_clamp() {
    check(b"perp_to_funding_clamp", Field::PerpToFundingClamp, 8);
}

#[test]
fn empty_through_one_past_the_table() {
    for fill in [b'a', b'd', b'h', b'o', b'p', b'u', 0] {
        let bytes = [fill; 30];
        for len in 0..=30 {
            ignored(&bytes[..len]);
        }
    }
}

#[test]
fn shared_length_first_byte_dispatches() {
    // Length 13 splits on byte 0 ('h' vs 'd'); length 19 splits on byte 0 ('u' vs 'o').
    ignored(b"hefault_clamp");
    ignored(b"dl_only_perps");
    ignored(b"uverride_impact_usd");
    ignored(b"ose_binance_formula");
    for first in 0..=u8::MAX {
        let mut dc = *b"default_clamp";
        dc[0] = first;
        if first == b'd' {
            check(&dc, Field::DefaultClamp, 2);
        } else {
            ignored(&dc);
        }
        let mut hl = *b"hl_only_perps";
        hl[0] = first;
        if first == b'h' {
            check(&hl, Field::HlOnlyPerps, 4);
        } else {
            ignored(&hl);
        }
        let mut oi = *b"override_impact_usd";
        oi[0] = first;
        if first == b'o' {
            check(&oi, Field::OverrideImpactUsd, 1);
        } else {
            ignored(&oi);
        }
        let mut bf = *b"use_binance_formula";
        bf[0] = first;
        if first == b'u' {
            check(&bf, Field::UseBinanceFormula, 5);
        } else {
            ignored(&bf);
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
            ignored(&name[cut..]);
            ignored(&name[..name.len() - cut]);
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
        ignored(&[name, b"\0"].concat());
    }
    for rejected in [
        &b"assetToPremiums"[..],
        b"overrideImpactUsd",
        b"defaultClamp",
        b"defaultImpactUsd",
        b"hlOnlyPerps",
        b"useBinanceFormula",
        b"perpToFundingMultiplier",
        b"perpToFundingInterestRate",
        b"perpToFundingClamp",
        b"default-clamp",
        b"hl_only_perp",
        b"perp_to_funding_clamps",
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
