//! The system-address sweep 0x3bfc100 (slot 0x64e78e0), run from its entry
//! with every callee as target code by
//! `research/work-items/RE-008-node115-begin-block-spot-dust-sweep/verify.py`.
//! Columns: tag, token, px, users before, fees before, callees reached,
//! users after, fees after, alerts, status. Map forms (deque, B-tree) are
//! storage, not state, and are ignored here.
use std::collections::BTreeMap;

use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse, SpotTokenSpec};
use exchange::spot_system_sweep::{sweep_system_token, SweepScalePanic, SystemSweep};

const VECTORS: &str = include_str!("data/begin_block_spot_dust_sweep_115.tsv");

type Address = [u8; 20];
type Users = BTreeMap<Address, BTreeMap<usize, SpotBalance>>;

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

fn fees(text: &str) -> BTreeMap<usize, u64> {
    let (_form, entries) = text.split_once(':').unwrap();
    entries
        .split(',')
        .filter(|e| !e.is_empty())
        .map(|e| {
            let w = words(e);
            (w[0] as usize, w[1])
        })
        .collect()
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
fn sweep_matches_115() {
    let mut lines = VECTORS.lines();
    let specs = tokens(lines.next().unwrap());
    assert_eq!(specs.len(), 8);
    assert!(lines.next().unwrap().starts_with("tag\t"));
    let mut n = 0;
    let mut kinds = BTreeMap::new();
    for line in lines {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 10, "{line}");
        let (token, px): (usize, u64) = (c[1].parse().unwrap(), c[2].parse().unwrap());
        let mut spot = SpotClearinghouse {
            tokens: specs.clone(),
            user_states: users(c[3]),
            token_fees_collected: fees(c[4]),
            ..SpotClearinghouse::default()
        };
        let got = sweep_system_token(&mut spot, token, px);
        let (order, alerts, status) = match got {
            Ok(SystemSweep::Nothing) => ("-", "-", "ok"),
            Ok(SystemSweep::Refused) => ("hold", "-", "ok"),
            Ok(SystemSweep::Swept {
                amount,
                priced,
                fees_saturated,
            }) => {
                assert_eq!(
                    Some(amount),
                    users(c[3])[&address("E")].get(&token).map(|b| b.total),
                    "{}",
                    c[0]
                );
                (
                    if priced {
                        "hold,debit,price,fees"
                    } else {
                        "hold,debit,fees"
                    },
                    if fees_saturated { "0x6487460" } else { "-" },
                    "ok",
                )
            }
            Err(SweepScalePanic) => ("hold,debit,price", "-", "panic:panic@0x6476a48"),
        };
        assert_eq!((order, alerts, status), (c[5], c[8], c[9]), "{}", c[0]);
        assert_eq!(spot.user_states, users(c[6]), "{} users", c[0]);
        assert_eq!(spot.token_fees_collected, fees(c[7]), "{} fees", c[0]);
        *kinds.entry(order).or_insert(0) += 1;
        n += 1;
    }
    assert_eq!(n, 49);
    assert_eq!(kinds.len(), 5, "{kinds:?}");
}

/// Hand mutations of the model that the vectors must reject.
#[test]
fn sweep_vectors_reject_mutations() {
    let mut lines = VECTORS.lines();
    let specs = tokens(lines.next().unwrap());
    lines.next();
    let rows: Vec<Vec<&str>> = lines.map(|l| l.split('\t').collect()).collect();
    // A model that only sweeps an existing system row (no or_default insert).
    let lost = rows
        .iter()
        .filter(|c| !users(c[3]).contains_key(&address("E")))
        .count();
    assert!(lost >= 3, "vectors where the row is created: {lost}");
    assert!(rows.iter().any(
        |c| users(c[6]).get(&address("E")).is_some_and(|r| r.is_empty())
            && !users(c[3]).contains_key(&address("E"))
    ));
    // A model that sweeps the free part (total - hold) instead of refusing.
    let held = rows
        .iter()
        .filter(|c| {
            c[5] == "hold"
                && users(c[3])[&address("E")]
                    .get(&c[1].parse::<usize>().unwrap())
                    .is_some_and(|b| b.hold != 0 && b.hold < b.total)
        })
        .count();
    assert!(held >= 2, "partly held rows: {held}");
    // A model that keeps entry_ntl whenever px is given.
    let cleared = rows
        .iter()
        .filter(|c| {
            c[2] != "0" && c[1] != "0" && c[9] == "ok" && {
                let t: usize = c[1].parse().unwrap();
                let before = users(c[3])[&address("E")]
                    .get(&t)
                    .map_or(0, |b| b.entry_ntl);
                let after = users(c[6])[&address("E")]
                    .get(&t)
                    .map_or(0, |b| b.entry_ntl);
                before != 0 && after == 0
            }
        })
        .count();
    assert!(cleared >= 4, "entry_ntl cleared: {cleared}");
    assert!(specs[6].wei_per_lot().is_err());
}
