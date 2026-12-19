//! Replays the node #115 daily settlement interpreted by
//! `research/work-items/RE-004-i3913-daily-ledger-settlement/verify.py`: the apply loop and the
//! final credit of the reassess drivers `0x54c7b10` and `0x54c6f10`.

use std::collections::{BTreeMap, VecDeque};

use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::token_settlement::{
    Address, ReassessRecord, TokenStates, UserEntry, apply_batch, credit_collected,
};
use node115_fees::token_state::UserTokenState;

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-daily-ledger-settlement/cases.tsv");

#[derive(Default)]
struct Count(usize);

impl OverflowSink for Count {
    fn report(&mut self, kind: OverflowKind) {
        assert_eq!(kind, OverflowKind::UnsignedAdd);
        self.0 += 1;
    }
}

fn user(i: usize) -> Address {
    std::array::from_fn(|j| (((i + 1) * 37 + 11 * j) & 0xff) as u8)
}

fn payload(r: u64) -> [u64; 15] {
    std::array::from_fn(|j| ((r + 1) << 32) | (j as u64 + 1))
}

fn list(text: &str) -> Vec<&str> {
    if text == "-" {
        Vec::new()
    } else {
        text.split(',').collect()
    }
}

fn rows(text: &str) -> Vec<(u64, UserTokenState)> {
    list(text)
        .into_iter()
        .map(|row| {
            let words: Vec<u64> = row.split(':').map(|w| w.parse().unwrap()).collect();
            (
                words[0],
                UserTokenState::from_words(words[1..].try_into().unwrap()),
            )
        })
        .collect()
}

fn tokens(kind: &str, text: &str) -> TokenStates {
    let rows = rows(text);
    match kind {
        "deque" => TokenStates::Deque(rows.into_iter().collect::<VecDeque<_>>()),
        "tree" => TokenStates::Tree(rows.into_iter().collect::<BTreeMap<_, _>>()),
        other => panic!("kind {other}"),
    }
}

fn amounts(text: &str) -> BTreeMap<u64, u64> {
    list(text)
        .into_iter()
        .map(|row| {
            let (k, v) = row.split_once(':').unwrap();
            (k.parse().unwrap(), v.parse().unwrap())
        })
        .collect()
}

fn reports(text: &str) -> usize {
    let found = list(text);
    assert!(
        found.iter().all(|loc| *loc == "0x6487460"),
        "report Location {text}"
    );
    found.len()
}

#[test]
fn rust_settlement_reproduces_the_interpreted_cases() {
    let mut cases = 0;
    let mut variants = BTreeMap::new();
    for line in CASES.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 11, "{line}");
        let label = format!("{} {}", f[0], f[1]);
        let carry: u64 = f[2].parse().unwrap();
        let records: Vec<ReassessRecord> = list(f[3])
            .into_iter()
            .enumerate()
            .map(|(r, text)| {
                let p: Vec<&str> = text.split(':').collect();
                ReassessRecord {
                    tag: p[0].parse().unwrap(),
                    l: p[1].parse().unwrap(),
                    fee_state: payload(r as u64),
                    user: user(p[2].parse().unwrap()),
                }
            })
            .collect();
        let mut collected = amounts(f[4]);
        let mut users: Vec<(Address, UserEntry)> = if f[5] == "-" {
            Vec::new()
        } else {
            f[5].split(';')
                .map(|text| {
                    let p: Vec<&str> = text.split('|').collect();
                    let i: usize = p[0].parse().unwrap();
                    let entry = UserEntry {
                        fee_state: Some(payload(100 + i as u64)),
                        tokens: tokens(p[1], p[3]),
                        l: p[2].parse().unwrap(),
                    };
                    (user(i), entry)
                })
                .collect()
        };

        let mut batch = Count::default();
        let total = apply_batch(&mut users, &records, carry, &mut batch);
        let mut last = Count::default();
        credit_collected(&mut collected, total, &mut last);

        assert_eq!(total.to_string(), f[6], "{label}: total");
        assert_eq!(collected, amounts(f[7]), "{label}: token_fees_collected");
        let want: Vec<&str> = if f[8] == "-" {
            Vec::new()
        } else {
            f[8].split(';').collect()
        };
        assert_eq!(users.len(), want.len(), "{label}: user count");
        for ((address, entry), text) in users.iter().zip(want) {
            let p: Vec<&str> = text.split('|').collect();
            let i: usize = p[0].parse().unwrap();
            assert_eq!(*address, user(i), "{label}: user order");
            let fee_state = match p[1] {
                "-" => None,
                s if s.starts_with('u') => Some(payload(100 + s[1..].parse::<u64>().unwrap())),
                s => Some(payload(s.parse().unwrap())),
            };
            assert_eq!(entry.fee_state, fee_state, "{label}: F of user {i}");
            assert_eq!(
                entry.tokens.is_tree(),
                p[2] == "tree",
                "{label}: kind of user {i}"
            );
            assert_eq!(entry.tokens.rows(), rows(p[4]), "{label}: T of user {i}");
            assert_eq!(entry.l.to_string(), p[3], "{label}: l of user {i}");
        }
        assert_eq!(batch.0, reports(f[9]), "{label}: batch reports");
        assert_eq!(last.0, reports(f[10]), "{label}: final reports");
        *variants.entry(f[0].to_string()).or_insert(0) += 1;
        cases += 1;
    }
    assert_eq!(cases, 58);
    assert_eq!(variants.len(), 2);
}

#[test]
fn tag_two_never_touches_the_ledger_and_tag_bit_zero_decides_the_destination() {
    let cell = UserTokenState::from_words([1, 10, 2, 3, 4, 7]);
    for (tag, u, total) in [(0u8, 10, 7), (1, 17, 0), (2, 10, 0), (4, 10, 7), (5, 17, 0)] {
        let mut users = vec![(
            user(0),
            UserEntry {
                fee_state: None,
                tokens: TokenStates::Deque(VecDeque::from([(0, cell)])),
                l: 9,
            },
        )];
        let record = ReassessRecord {
            tag,
            l: 33,
            fee_state: payload(0),
            user: user(0),
        };
        let got = apply_batch(&mut users, &[record], 0, &mut Count::default());
        assert_eq!(got, total, "tag {tag}");
        let row = users[0].1.tokens.rows()[0].1;
        assert_eq!(row.u, u, "tag {tag}");
        assert_eq!(row.t, if tag == 2 { 7 } else { 0 }, "tag {tag}");
        assert_eq!(users[0].1.l, if tag == 2 { 9 } else { 33 }, "tag {tag}");
    }
}
