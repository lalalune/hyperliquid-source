//! The split of the dust proceeds 0x3bfaec0 (slot 0x64e78f0), run from its
//! entry by `research/work-items/RE-008-i3919-begin-block-dust-proceeds/verify.py`.
//! Columns: tag, users argument (form:user/amount), total, users before,
//! records before (spot +0x590), calls, users after, records after, the
//! returned set, alerts, status. Map forms are storage and are ignored here.
use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::spot_clearinghouse::{
    SpotBalance, SpotClearinghouse, SpotClearinghouseError, SpotTokenSpec,
};
use exchange::spot_dust_proceeds::pay_dust_proceeds;

const VECTORS: &str = include_str!("data/begin_block_spot_dust_proceeds_115.tsv");

type Address = [u8; 20];

fn address(name: &str) -> Address {
    let byte = match name {
        "E" => 0xee,
        "D" => 0x5d,
        "O" => 0x0e,
        "P" => 0xa7,
        "Q" => 0x33,
        "R" => 0x01,
        "S" => 0x02,
        "T" => 0xfe,
        "U" => 0x80,
        "V" => 0x7f,
        _ => panic!("address {name}"),
    };
    [byte; 20]
}

fn items(text: &str, by: char) -> impl Iterator<Item = &str> {
    text.split(by)
        .filter(|item| !item.is_empty() && *item != "-")
}

fn users(text: &str) -> BTreeMap<Address, BTreeMap<usize, SpotBalance>> {
    let row = |user: &str| {
        let parts: Vec<&str> = user.split(':').collect();
        let entry = |e: &str| {
            let w: Vec<u64> = e.split('/').map(|w| w.parse().unwrap()).collect();
            let balance = SpotBalance {
                total: w[1],
                hold: w[2],
                entry_ntl: w[3],
            };
            (w[0] as usize, balance)
        };
        (address(parts[0]), items(parts[2], ',').map(entry).collect())
    };
    items(text, ';').map(row).collect()
}

fn records(text: &str) -> BTreeMap<Address, BTreeSet<usize>> {
    let row = |row: &str| {
        let (who, set) = row.strip_suffix('}').unwrap().split_once('{').unwrap();
        let tokens = items(set, ',').map(|t| t.parse().unwrap()).collect();
        (address(who), tokens)
    };
    items(text, ';').map(row).collect()
}

#[test]
fn proceeds_match_115() {
    let (mut paid, mut errors, mut stopped) = (0, 0, 0);
    for line in VECTORS.lines().skip(2) {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 11, "{line}");
        let amounts: BTreeMap<Address, u64> = items(c[1].split_once(':').unwrap().1, ',')
            .map(|e| e.split_once('/').unwrap())
            .map(|(who, amount)| (address(who), amount.parse().unwrap()))
            .collect();
        let tokens = if c[0].ends_with('*') { 0 } else { 1 };
        let spec = SpotTokenSpec {
            name: "USDC".into(),
            sz_decimals: 8,
            wei_decimals: 8,
        };
        let mut spot = SpotClearinghouse {
            tokens: vec![spec; tokens],
            user_states: users(c[3]),
            ..SpotClearinghouse::default()
        };
        let mut recs = records(c[4]);
        match pay_dust_proceeds(&mut spot, &mut recs, &amounts, c[2].parse().unwrap()) {
            Ok(out) => {
                assert_eq!(c[10], "0x1a2", "{}", c[0]);
                let mut calls = vec!["split"];
                calls.extend(out.paid.iter().flat_map(|_| ["hold", "record"]));
                calls.extend(out.stopped.then_some("hold"));
                assert_eq!(calls.join(","), c[5], "{} calls", c[0]);
                let set: BTreeSet<Address> = items(c[8], ',').map(address).collect();
                assert_eq!(out.paid, set, "{} returned set", c[0]);
                let alerts = items(c[9], ',').filter(|a| *a == "0x6487460").count();
                assert_eq!(out.saturation_reports, alerts, "{} alerts", c[0]);
                paid += 1;
                stopped += usize::from(out.stopped);
            }
            Err(SpotClearinghouseError::DistributionInvariant(text)) => {
                // The harness does not make a formatted text.
                let expected = c[10].strip_prefix("0x109").expect(c[0]);
                assert!(
                    expected.is_empty() || expected[1..] == text,
                    "{} {text}",
                    c[0]
                );
                errors += 1;
            }
            Err(other) => panic!("{} {other:?}", c[0]),
        }
        assert_eq!(spot.user_states, users(c[6]), "{} users", c[0]);
        assert_eq!(recs, records(c[7]), "{} records", c[0]);
    }
    assert_eq!((paid, errors, stopped), (39, 5, 8));
}
