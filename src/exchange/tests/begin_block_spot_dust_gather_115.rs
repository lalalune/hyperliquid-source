//! The dust collection 0x3bfc7e0 (slot 0x64e78d8), run from its entry with
//! every callee as target code by
//! `research/work-items/RE-008-node115-begin-block-spot-dust-gather/verify.py`.
//! Columns: tag, token, px, users argument (user/amount), users before,
//! records before (spot +0x590), callees reached, users after, records
//! after, alerts, status. Map forms are storage and are ignored here.
use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse, SpotTokenSpec};
use exchange::spot_dust_gather::gather_dust_to_system;
use exchange::spot_system_sweep::SweepScalePanic;

const VECTORS: &str = include_str!("data/begin_block_spot_dust_gather_115.tsv");

type Address = [u8; 20];
type Users = BTreeMap<Address, BTreeMap<usize, SpotBalance>>;
type Records = BTreeMap<Address, BTreeSet<usize>>;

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

fn words(entry: &str) -> Vec<u64> {
    entry.split('/').map(|w| w.parse().unwrap()).collect()
}

fn users(text: &str) -> Users {
    let mut out = Users::new();
    if text == "-" {
        return out;
    }
    for user in text.split(';') {
        let mut parts = user.splitn(3, ':');
        let who = address(parts.next().unwrap());
        let _form = parts.next().unwrap();
        let row = out.entry(who).or_default();
        for e in parts.next().unwrap().split(',').filter(|e| !e.is_empty()) {
            let w = words(e);
            row.insert(
                w[0] as usize,
                SpotBalance {
                    total: w[1],
                    hold: w[2],
                    entry_ntl: w[3],
                },
            );
        }
    }
    out
}

fn records(text: &str) -> Records {
    let mut out = Records::new();
    if text == "-" {
        return out;
    }
    for row in text.split(';') {
        let (who, set) = row.split_once('{').unwrap();
        let set = set.strip_suffix('}').unwrap();
        out.insert(
            address(who),
            set.split(',')
                .filter(|t| !t.is_empty())
                .map(|t| t.parse().unwrap())
                .collect(),
        );
    }
    out
}

fn tokens(header: &str) -> Vec<SpotTokenSpec> {
    let list = header.split_once(": ").unwrap().1;
    list.split(' ')
        .map(|t| {
            let mut it = t.rsplitn(3, '/');
            let wei = it.next().unwrap().parse().unwrap();
            let sz = it.next().unwrap().parse().unwrap();
            SpotTokenSpec {
                name: it.next().unwrap().to_owned(),
                sz_decimals: sz,
                wei_decimals: wei,
            }
        })
        .collect()
}

#[test]
fn gather_matches_115() {
    let mut lines = VECTORS.lines();
    let specs = tokens(lines.next().unwrap());
    assert!(lines.next().unwrap().starts_with("tag\t"));
    let mut n = 0;
    for line in lines {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 11, "{line}");
        let (token, px): (usize, u64) = (c[1].parse().unwrap(), c[2].parse().unwrap());
        let group: Vec<Address> = if c[3] == "-" {
            Vec::new()
        } else {
            c[3].split(',')
                .map(|e| address(e.split_once('/').unwrap().0))
                .collect()
        };
        let mut spot = SpotClearinghouse {
            tokens: specs.clone(),
            user_states: users(c[4]),
            ..SpotClearinghouse::default()
        };
        let mut recs = records(c[5]);
        let got = gather_dust_to_system(&mut spot, &mut recs, token, &group, px);
        let alerts = c[9].split(',').filter(|a| *a == "0x6487460").count();
        let (priced, status, reports) = match got {
            Ok(g) => {
                let before = users(c[4]);
                let sum = group
                    .iter()
                    .filter_map(|u| before.get(u).and_then(|r| r.get(&token)))
                    .fold(0u64, |s, b| s.saturating_add(b.total));
                assert_eq!(g.amount, sum, "{}", c[0]);
                (g.priced, "ok", g.saturation_reports)
            }
            Err(SweepScalePanic) => (true, "panic:panic@0x6476a48", 0),
        };
        let order = if priced {
            "update,record,price"
        } else {
            "update,record"
        };
        assert_eq!((order, status), (c[6], c[10]), "{}", c[0]);
        if status == "ok" {
            assert_eq!(reports, alerts, "{} alerts", c[0]);
        }
        assert_eq!(spot.user_states, users(c[7]), "{} users", c[0]);
        assert_eq!(recs, records(c[8]), "{} records", c[0]);
        assert!(spot.token_fees_collected.is_empty());
        n += 1;
    }
    assert_eq!(n, 32);
}
