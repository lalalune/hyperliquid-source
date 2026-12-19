//! RE-010 #3924. Arm 21 (validator_l1_vote) vote handler against the interpreted node #115 handler.
//!
//! Reads `research/work-items/RE-010-node115-validator-l1-vote-handler/cases.tsv`. Each row was derived by
//! interpreting the three copies 0x2bef7b0, 0x54cbc70 and 0x54cc2e0 of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in `tools/x86_115.py`, with the signer
//! lookup 0x3c3d240, the tracker 0x3691520 and the apply call 0x2913750 stubbed. `l1_vote::handle` must record
//! the vote under the same account, apply it in the same rows and give the same reply.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{handle, variant, voter, NICHE_BASE},
};
use std::collections::BTreeMap;

const USER: Address = [0x31; 20];
const VALIDATOR: Address = [0x81; 20];
const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-validator-l1-vote-handler/cases.tsv");

/// The first word each row used: the niche word, or for O the word named in the scenario.
fn word(name: &str, letter: &str) -> u64 {
    let index = "DQCPGOE".find(letter).unwrap() as u64;
    if index != 5 {
        return NICHE_BASE + index;
    }
    if name.starts_with("O_niche_word") {
        return NICHE_BASE + 5;
    }
    let hex = name
        .strip_prefix("O_word_")
        .unwrap()
        .split('_')
        .next()
        .unwrap();
    u64::from_str_radix(hex, 16).unwrap()
}

#[derive(Clone, Debug, PartialEq)]
struct Vote(u64);

#[test]
fn validator_l1_vote_handler_agrees_with_interpreted_node() {
    let mut lines = CASES.lines();
    assert!(lines.next().unwrap().starts_with("scenario\tvariant\t"));
    let mut rows = 0;
    for line in lines {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 13, "{line}");
        let (name, letter, lookup, node_voter, tracker, node_apply, reply) =
            (c[0], c[1], c[4], c[5], c[6], c[8], c[10]);
        let w = word(name, letter);
        assert_eq!(variant(w), "DQCPGOE".find(letter).unwrap() as u8, "{name}");
        // A row whose lookup returns Some has a validator whose signer is the user. A decoy validator ordered
        // first with another signer must not match.
        let mut signers = BTreeMap::new();
        signers.insert([0x10; 20], [0x77; 20]);
        if !name.ends_with("_user") {
            signers.insert(VALIDATOR, USER);
        }
        assert_eq!(
            lookup != "-",
            w < NICHE_BASE,
            "{name}: lookup runs only for dataful O words"
        );
        let expected_voter = match node_voter {
            "user" => USER,
            "validator" => VALIDATOR,
            other => panic!("{name}: voter {other}"),
        };
        assert_eq!(voter(w, USER, &signers), expected_voter, "{name}");

        let input = Vote(w);
        let mut recorded = None;
        let mut applied = None;
        let got = handle(
            w,
            USER,
            &signers,
            &input,
            |who, v| {
                recorded = Some((who, v));
                match tracker {
                    "err" => Err(0x2cu16),
                    t => Ok(t.strip_prefix("ok:").unwrap().parse::<u8>().unwrap()),
                }
            },
            |v| {
                applied = Some(v);
                match node_apply {
                    "err" => Err(0x37),
                    _ => Ok(()),
                }
            },
        );
        assert_eq!(recorded, Some((expected_voter, input.clone())), "{name}");
        assert_eq!(applied.is_some(), node_apply != "-", "{name}: apply call");
        if let Some(v) = applied {
            assert_eq!(v, input, "{name}: apply receives a clone of the vote");
        }
        let node = match reply {
            "ok:0" => Ok(false),
            "ok:1" => Ok(true),
            r if r.starts_with("err:0x2c,") => Err(0x2c),
            r if r.starts_with("err:0x37,") => Err(0x37),
            other => panic!("{name}: reply {other}"),
        };
        assert_eq!(got, node, "{name}");
        assert_eq!(c[11], "input", "{name}: the input vote is dropped once");
        rows += 1;
    }
    assert_eq!(rows, 57);
}
