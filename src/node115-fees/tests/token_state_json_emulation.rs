//! Replays the node #115 serializer outputs interpreted by
//! `research/work-items/RE-004-i3913-token-ledger-fields/verify.py`: the ledger cell serializer
//! `0x3c1df50` and the `"T"` field writer `0x4655f10`, on deque and B-tree ledgers.

use std::collections::BTreeMap;

use node115_fees::token_state::{UserTokenState, WIRE_KEYS, write_ledger_field_pretty};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-token-ledger-fields/cases.tsv");

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn words(text: &str) -> [u64; 6] {
    let parsed: Vec<u64> = text.split(':').map(|w| w.parse().unwrap()).collect();
    parsed.try_into().unwrap()
}

fn rows(text: &str) -> Vec<(u64, UserTokenState)> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|row| {
            let (key, rest) = row.split_once(':').unwrap();
            (
                key.parse().unwrap(),
                UserTokenState::from_words(words(rest)),
            )
        })
        .collect()
}

#[test]
fn rust_writers_reproduce_the_interpreted_outputs() {
    let (mut cells, mut ledgers, mut trees) = (0, 0, 0);
    for line in CASES.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let indent = String::from_utf8(unhex(f[5])).unwrap();
        let level: usize = f[6].parse().unwrap();
        let want = String::from_utf8(unhex(f[7])).unwrap();
        let mut got = String::new();
        match f[0] {
            "cell" => {
                UserTokenState::from_words(words(f[2])).write_pretty(&mut got, &indent, level);
                cells += 1;
            }
            "ledger" => {
                let mut rows = rows(f[2]);
                if f[3].starts_with("tree/") {
                    // A B-tree ledger iterates in ascending key order.
                    let sorted: BTreeMap<u64, UserTokenState> = rows.into_iter().collect();
                    rows = sorted.into_iter().collect();
                    trees += 1;
                }
                write_ledger_field_pretty(&mut got, rows, &indent, level, f[4] == "1");
                ledgers += 1;
            }
            other => panic!("kind {other}"),
        }
        assert_eq!(got, want, "{}", f[1]);
    }
    assert_eq!((cells, ledgers, trees), (77, 9, 2));
}

#[test]
fn every_word_has_its_own_key() {
    // Each single-word cell names exactly that word: the key order is part of the evidence.
    for (i, key) in WIRE_KEYS.iter().enumerate() {
        let mut w = [0u64; 6];
        w[i] = 7;
        let mut got = String::new();
        UserTokenState::from_words(w).write_pretty(&mut got, "  ", 0);
        assert_eq!(got, format!("{{\n  \"{key}\": 7\n}}"));
    }
}

#[test]
fn a_wrong_key_order_is_refuted() {
    // Control: swapping U and C in the writer changes an interpreted output.
    let line = CASES
        .lines()
        .find(|l| l.starts_with("cell\tmask 3f\t"))
        .unwrap();
    let f: Vec<&str> = line.split('\t').collect();
    let w = words(f[2]);
    let swapped = UserTokenState::from_words([w[0], w[2], w[1], w[3], w[4], w[5]]);
    let mut got = String::new();
    swapped.write_pretty(&mut got, "  ", 1);
    assert_ne!(got, String::from_utf8(unhex(f[7])).unwrap());
}
