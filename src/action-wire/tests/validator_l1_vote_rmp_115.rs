//! ValidatorL1VoteAction MessagePack bytes of the four #115 rmp-serde serializers 0x50cd9b0, 0x50d0cc0, 0x46d0470
//! and 0x46cde00, interpreted from the pinned ELF by
//! research/work-items/RE-010-i3912-validator-l1-vote-rmp-bytes/verify.py (D, Q, C, P, G, E and the 13 O operations;
//! struct-map flag clear and set). `NestedAction::ValidatorL1Vote(..).encode(mode)` must write the same bytes and decode them back.
use action_wire::user::{
    nested::{
        outcome::{EvmRebalance, ValidatorL1Vote as Vote},
        NestedAction,
    },
    ContainerMode,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-i3912-validator-l1-vote-rmp-bytes/vectors.tsv"
);

/// Hex, where `{xx*count}` stands for `count` bytes `xx` (verify.py writes runs of 64 or more that way).
fn hex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(run) = rest.strip_prefix('{') {
            let end = run.find('}').unwrap();
            let (byte, count) = run[..end].split_once('*').unwrap();
            let byte = u8::from_str_radix(byte, 16).unwrap();
            out.extend(std::iter::repeat_n(byte, count.parse().unwrap()));
            rest = &run[end + 1..];
        } else {
            out.push(u8::from_str_radix(&rest[..2], 16).unwrap());
            rest = &rest[2..];
        }
    }
    out
}
fn address(bytes: &[u8]) -> [u8; 20] {
    bytes.try_into().unwrap()
}
fn flag(text: &str) -> bool {
    match text {
        "0" => false,
        "1" => true,
        _ => panic!("flag {text}"),
    }
}

#[test]
fn validator_l1_vote_matches_115_rmp_serde_serializers() {
    let mut counts = std::collections::BTreeMap::new();
    let mut operations = std::collections::BTreeMap::new();
    for line in VECTORS.lines().skip(1) {
        let r: Vec<&str> = line.split('\t').collect();
        assert_eq!(r.len(), 5, "{line}");
        if r[0] == "O" {
            // O rows: the value was built by RE-005-node115-outcome-wire/outcomes.py (operation r[2], case r[3]); the
            // bytes must decode to an O vote, encode back unchanged, and both modes must give the same value.
            let expected = hex(r[4]);
            let mode = if r[1] == "1" {
                ContainerMode::Map
            } else {
                ContainerMode::Array
            };
            let action = NestedAction::decode(&expected)
                .unwrap_or_else(|| panic!("O {} case {} named={}", r[2], r[3], r[1]));
            assert!(matches!(action, NestedAction::ValidatorL1Vote(Vote::O(_))));
            assert_eq!(
                action.encode(mode).unwrap(),
                expected,
                "O {} case {}",
                r[2],
                r[3]
            );
            let shown = format!("{action:?}");
            match operations.entry((r[2], r[3])) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(shown);
                }
                std::collections::btree_map::Entry::Occupied(slot) => {
                    assert_eq!(slot.get(), &shown)
                }
            }
            *counts.entry((r[0], r[1])).or_insert(0) += 1;
            continue;
        }
        let a = if r[0] == "E" { Vec::new() } else { hex(r[2]) };
        let text = std::str::from_utf8(&a).unwrap_or("");
        let b = r[3];
        let vote = match r[0] {
            "D" => Vote::D(text),
            "Q" => Vote::Q(address(&a), flag(b)),
            "C" => Vote::C(text, address(&hex(b))),
            "P" => Vote::P(text, flag(b)),
            "G" => Vote::G(text, flag(b)),
            "E" => {
                let rows = hex(b);
                Vote::E(EvmRebalance {
                    token: r[2].parse().unwrap(),
                    technical_staker: address(&rows[0..20]),
                    treasury_staker: address(&rows[20..40]),
                    treasury_evm_address: address(&rows[40..60]),
                    evm_rebalance_contract: address(&rows[60..80]),
                })
            }
            other => panic!("vote {other}"),
        };
        let mode = match r[1] {
            "0" => ContainerMode::Array,
            "1" => ContainerMode::Map,
            other => panic!("named {other}"),
        };
        let expected = hex(r[4]);
        let action = NestedAction::ValidatorL1Vote(vote);
        assert_eq!(
            action.encode(mode).unwrap(),
            expected,
            "{} named={}",
            r[0],
            r[1]
        );
        assert_eq!(
            NestedAction::decode(&expected).as_ref(),
            Some(&action),
            "{} named={}",
            r[0],
            r[1]
        );
        *counts.entry((r[0], r[1])).or_insert(0) += 1;
    }
    assert_eq!(operations.len(), 13 * 8);
    let want = [
        ("C", 3),
        ("D", 9),
        ("E", 12),
        ("G", 3),
        ("O", 104),
        ("P", 3),
        ("Q", 4),
    ];
    for (vote, n) in want {
        for named in ["0", "1"] {
            assert_eq!(counts.get(&(vote, named)), Some(&n), "{vote} named={named}");
        }
    }
    assert_eq!(counts.len(), 14);
}

#[test]
fn validator_l1_vote_rmp_vectors_reject_corruption() {
    // Each recorded body with one byte changed (the variant key, then the last byte) is not what encode() writes.
    for line in VECTORS.lines().skip(1).filter(|l| l.starts_with("Q\t")) {
        let r: Vec<&str> = line.split('\t').collect();
        let good = hex(r[4]);
        let a = hex(r[2]);
        let action = NestedAction::ValidatorL1Vote(Vote::Q(address(&a), flag(r[3])));
        let mode = if r[1] == "1" {
            ContainerMode::Map
        } else {
            ContainerMode::Array
        };
        let written = action.encode(mode).unwrap();
        assert_eq!(written, good);
        for at in [23, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x01;
            assert_ne!(written, bad);
            assert_ne!(NestedAction::decode(&bad).as_ref(), Some(&action));
        }
    }
}
