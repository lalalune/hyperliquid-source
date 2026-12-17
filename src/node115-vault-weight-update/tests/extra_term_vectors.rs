//! Node #115 vectors for the vault amount extra term. Every expected result
//! was produced by interpreting the target bytes, not by this crate:
//! `research/work-items/RE-010-node115-vault-extra-term-vectors/verify.py`
//! runs `0x3694920` alone (`bole` rows) and `0x44a9430` with its third-store
//! lookup `0x369a210`, `0x3694920` and `0x63efec0` on real bytes (`amount`
//! rows) in `tools/x86_115.py`. Each row is checked with tree and ring stores.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use node115_vault_weight_update::amount::{
    AmountOverflow, AmountStore, ExtraError, ThirdAmounts, ThirdIndex, ThirdValue,
};

const VECTORS: &str = include_str!("extra_term_vectors.tsv");
const POISON: u64 = 0x5a5a_5a5a_5a5a_5a5a;

fn number(text: &str) -> u64 {
    text.parse().expect("vector number")
}

fn store<const N: usize>(mut rows: Vec<(u64, [u64; N])>, ring: bool) -> AmountStore<N> {
    rows.sort_by_key(|row| row.0);
    if ring {
        AmountStore::Ring(rows.into_iter().collect())
    } else {
        AmountStore::Tree(rows.into_iter().collect())
    }
}

/// Reserve records `token:borrow_index:supply_index`: words 11 (+0x58) and
/// 15 (+0x78) of the 176-byte value; every other word is poisoned.
fn factors(field: &str, ring: bool) -> AmountStore<22> {
    let rows = match field {
        "-" => Vec::new(),
        _ => field
            .split(',')
            .map(|item| {
                let parts: Vec<u64> = item.split(':').map(number).collect();
                let mut words = [POISON; 22];
                words[11] = parts[1];
                words[15] = parts[2];
                (parts[0], words)
            })
            .collect(),
    };
    store(rows, ring)
}

/// User token map `token:w0:w8:w10:w18`, or `absent` when the address has no row.
fn tokens(field: &str, ring: bool) -> Option<AmountStore<4>> {
    match field {
        "absent" => None,
        "-" => Some(store(Vec::new(), ring)),
        _ => Some(store(
            field
                .split(',')
                .map(|item| {
                    let parts: Vec<u64> = item.split(':').map(number).collect();
                    (parts[0], [parts[1], parts[2], parts[3], parts[4]])
                })
                .collect(),
            ring,
        )),
    }
}

fn rows(family: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|row| row[0] == family)
        .collect()
}

#[test]
fn convert_matches_node115_0x3694920() {
    let rows = rows("bole");
    assert_eq!(rows.len(), 761);
    let (mut missing, mut overflow) = (0, 0);
    for row in &rows {
        let (kind, value) = row[6].split_once(':').unwrap();
        let expected = match (kind, value) {
            ("ok", value) => Ok(number(value)),
            ("err", "3") => Err(ExtraError::Overflow),
            ("err", "9") => Err(ExtraError::MissingFactor),
            other => panic!("unexpected result {other:?}"),
        };
        missing += usize::from(expected == Err(ExtraError::MissingFactor));
        overflow += usize::from(expected == Err(ExtraError::Overflow));
        for ring in [false, true] {
            let user = tokens(row[3], ring).expect("bole rows carry a token map");
            let got = user.convert(&factors(row[2], ring), number(row[4]), row[5] == "1");
            assert_eq!(got, expected, "case {} ring {ring}", row[1]);
        }
    }
    assert!(missing > 50 && overflow > 10, "{missing} {overflow}");
}

#[test]
fn finish_matches_node115_0x44a9430() {
    let rows = rows("amount");
    assert_eq!(rows.len(), 400);
    let key = [0x11; 20];
    let mut reported = 0;
    for row in &rows {
        let (base, held) = row[4].split_once(':').unwrap();
        let (value, events) = row[6].split_once('|').unwrap();
        let expected: Vec<AmountOverflow> = match events {
            "-" => Vec::new(),
            _ => events
                .split(',')
                .map(|location| match location {
                    "6487460" => AmountOverflow::UnsignedSum,
                    "648ba50" => AmountOverflow::SignedTotal,
                    other => panic!("unknown location {other}"),
                })
                .collect(),
        };
        reported += usize::from(!expected.is_empty());
        for ring in [false, true] {
            let addresses = match tokens(row[3], ring) {
                None => ThirdIndex::Tree(BTreeMap::new()),
                Some(store) => {
                    let value = ThirdValue {
                        store,
                        ..ThirdValue::default()
                    };
                    ThirdIndex::Tree(BTreeMap::from([(key, value)]))
                }
            };
            let fallback = OnceLock::new();
            if row[5] == "1" {
                fallback.get_or_init(ThirdValue::default);
            }
            let third = ThirdAmounts {
                factors: &factors(row[2], ring),
                addresses: &addresses,
                fallback: &fallback,
            };
            let mut seen = Vec::new();
            let got = third.finish(&key, base.parse().unwrap(), number(held), |site| {
                seen.push(site)
            });
            assert_eq!(
                got,
                value.parse::<i64>().unwrap(),
                "case {} ring {ring}",
                row[1]
            );
            assert_eq!(seen, expected, "case {} ring {ring}", row[1]);
        }
    }
    assert!(reported > 0, "{reported}");
}
