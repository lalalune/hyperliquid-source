//! RE-009 #3923. Threshold dispatcher case 1 (tracker name `v`) against the
//! interpreted node #115 functions.
//!
//! Reads `research/work-items/RE-009-i3923-l1-vote-recheck-115/oracle.tsv`.
//! Every scenario was derived in `tools/x86_115.py` from node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`): the
//! tracked votes were built by the vote add 0x3f0e460, then the setter ran
//! with selector 1 through its dispatcher, 0x5b94490 / 0x5b8b5a0 / 0x23489f0,
//! the closure 0x50ee500 and the round scan 0x3688520, in three layouts that
//! give identical rows. `set_signer_fraction_and_decide` must decide the same
//! votes in the same order and leave the same finished and pending bytes.
use action_dispatch::{
    action_wire::Address,
    l1_vote::{TrackedVote, TrackerTime, VoteKey, VoteRound},
    l1_vote_recheck::{expired, set_signer_fraction_and_decide},
};
use std::collections::{BTreeMap, BTreeSet};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-i3923-l1-vote-recheck-115/oracle.tsv");

/// verify.py's members: a<i> is 0x10 + 4 * i followed by 1..=19; x is 0x05.
fn member(name: &str) -> Address {
    let first = match name {
        "x" => 0x05,
        a => 0x10 + 4 * a.strip_prefix('a').unwrap().parse::<u8>().unwrap(),
    };
    std::array::from_fn(|i| if i == 0 { first } else { i as u8 })
}

fn members(text: &str) -> BTreeSet<Address> {
    if text == "-" {
        return BTreeSet::new();
    }
    text.split(',').map(member).collect()
}

fn key(text: &str) -> VoteKey {
    let parts: Vec<&str> = text.split(':').collect();
    let flag = |s: &str| s == "1";
    match parts[0] {
        "D" => VoteKey::D(parts[1].as_bytes().to_vec()),
        "Q" => VoteKey::Q(member(parts[1]), flag(parts[2])),
        "C" => VoteKey::C(parts[1].as_bytes().to_vec(), member(parts[2])),
        "P" => VoteKey::P(parts[1].as_bytes().to_vec(), flag(parts[2])),
        "G" => VoteKey::G(parts[1].as_bytes().to_vec(), flag(parts[2])),
        "E" => VoteKey::E {
            token: parts[1].parse().unwrap(),
            technical_staker: member(parts[2]),
            treasury_staker: member("a41"),
            treasury_evm_address: member("a42"),
            evm_rebalance_contract: member("a43"),
        },
        other => panic!("key kind {other}"),
    }
}

fn bits(text: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(text, 16).unwrap())
}

fn time(text: &str) -> TrackerTime {
    let v: Vec<i64> = text.split(',').map(|s| s.parse().unwrap()).collect();
    TrackerTime {
        days: v[0],
        secs: v[1] as u32,
        nanos: v[2] as u32,
    }
}

struct Row<'a> {
    cols: Vec<&'a str>,
}

impl Row<'_> {
    fn entry(&self) -> TrackedVote {
        let c = &self.cols;
        let weights = if c[2] == "-" {
            BTreeMap::new()
        } else {
            c[2].split(',')
                .map(|kv| {
                    let (k, v) = kv.split_once('=').unwrap();
                    (member(k), v.parse().unwrap())
                })
                .collect()
        };
        let round = (c[7] != "none").then(|| {
            let p: Vec<&str> = c[7].split(';').collect();
            VoteRound {
                pending: p[0] == "1",
                validators: members(p[1]),
                signers: members(p[2]),
            }
        });
        TrackedVote {
            weights,
            fraction: bits(c[3]),
            expires: time(c[4]),
            finished: c[6] == "1",
            signer_fraction: bits(c[8]),
            round,
        }
    }
}

fn scenarios() -> Vec<Vec<Row<'static>>> {
    let mut out: Vec<Vec<Row>> = Vec::new();
    let mut last = "";
    for line in ORACLE.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 16, "{line}");
        if cols[0] != last {
            out.push(Vec::new());
            last = cols[0];
        }
        out.last_mut().unwrap().push(Row { cols });
    }
    out
}

#[test]
fn selector_one_matches_115() {
    let all = scenarios();
    // 66 scenarios; the two empty trackers have no rows.
    assert_eq!(all.len(), 64);
    let (mut entries, mut applied) = (0, 0);
    for rows in &all {
        let name = rows[0].cols[0];
        let mut tracked = BTreeMap::new();
        for row in rows {
            assert!(
                tracked.insert(key(row.cols[1]), row.entry()).is_none(),
                "{name}"
            );
        }
        // The fixture rows are in storage order; it must be the map's key order.
        let order: Vec<VoteKey> = rows.iter().map(|r| key(r.cols[1])).collect();
        assert!(tracked.keys().eq(order.iter()), "{name}: storage order");
        let c = &rows[0].cols;
        let q = bits(c[9]);
        let now = time(c[5]);
        let signer_set = members(c[10]);
        let enabled = c[11] == "1";
        let decided = set_signer_fraction_and_decide(&mut tracked, enabled, q, now, &signer_set);
        let mut want: Vec<(usize, VoteKey)> = rows
            .iter()
            .filter(|r| r.cols[13] != "-")
            .map(|r| (r.cols[13].parse().unwrap(), key(r.cols[1])))
            .collect();
        want.sort_by_key(|(i, _)| *i);
        let want: Vec<VoteKey> = want.into_iter().map(|(_, k)| k).collect();
        assert_eq!(decided, want, "{name}: decided votes");
        for row in rows {
            let e = &tracked[&key(row.cols[1])];
            assert_eq!(
                e.finished,
                row.cols[14] == "1",
                "{name} {}: finished",
                row.cols[1]
            );
            let pending = e.round.as_ref().map(|r| if r.pending { "1" } else { "0" });
            assert_eq!(
                pending.unwrap_or("none"),
                row.cols[15],
                "{name} {}: pending",
                row.cols[1]
            );
            assert_eq!(e.signer_fraction.to_bits(), q.to_bits(), "{name}: q stored");
        }
        entries += rows.len();
        applied += decided.len();
    }
    assert_eq!((entries, applied), (603, 250));
}

#[test]
fn expiry_compares_date_then_seconds_then_nanos() {
    let now = TrackerTime {
        days: 10,
        secs: 5,
        nanos: 7,
    };
    let at = |days, secs, nanos| TrackerTime { days, secs, nanos };
    assert!(!expired(now, now));
    assert!(expired(now, at(10, 5, 6)));
    assert!(expired(now, at(10, 4, 999_999_999)));
    assert!(expired(now, at(9, 86_399, 999_999_999)));
    assert!(!expired(now, at(10, 5, 8)));
    assert!(!expired(now, at(11, 0, 0)));
}
