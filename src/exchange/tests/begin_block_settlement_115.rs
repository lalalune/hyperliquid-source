//! Node #115 settlement 0x44770f0, run whole inside begin_block 0x54a9c70
//! (research/work-items/RE-008-node115-begin-block-settlement/settle.py),
//! against `FundingLedger::distribute` (`distribute_with_margin`) and
//! `CompactFundingLedger::distribute`.
//!
//! Line: name, the rate map the row loop built (key:bits), oracle prices,
//! the 12 time bytes at exchange +0x60, the active set (`*` = all), then
//! before the call: accounts, absolute size totals, touched set; `=>`;
//! the records passed to 0x51fc8f0 (asset:payment:size:rate bits:notional:
//! user) and the same three fields after the phase. An account is
//! address:cross:nonzero count:rows, a row
//! asset/mode/leverage/isolated/size/three funding accumulators.

use exchange::funding_settlement::{Account, CompactFundingLedger, FundingLedger};
use exchange::funding_settlement_user::{Position, Timestamp};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU32;

const VECTORS: &str = include_str!("data/begin_block_settlement_115.tsv");

type Addr = [u8; 20];

fn addr(s: &str) -> Addr {
    let v: Vec<u8> = (0..20).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect();
    v.try_into().unwrap()
}

fn hex(a: &Addr) -> String {
    a.iter().map(|b| format!("{b:02x}")).collect()
}

fn list(s: &str) -> Vec<&str> {
    if s == "-" {
        vec![]
    } else {
        s.split(',').collect()
    }
}

#[derive(Clone)]
struct Row {
    asset: u64,
    mode: u32,
    leverage: u32,
    position: Position,
}

struct Before {
    accounts: BTreeMap<Addr, (i64, u64, Vec<Row>)>,
    totals: BTreeMap<u64, i64>,
    touched: BTreeSet<Addr>,
}

fn parse_accounts(f: [&str; 3]) -> Before {
    let mut accounts = BTreeMap::new();
    for a in list(f[0]) {
        let p: Vec<&str> = a.splitn(4, ':').collect();
        let rows = if p[3] == "-" {
            vec![]
        } else {
            p[3].split(';')
                .map(|r| {
                    let v: Vec<i64> = r.split('/').map(|x| x.parse::<i128>().unwrap() as i64).collect();
                    Row {
                        asset: v[0] as u64,
                        mode: v[1] as u32,
                        leverage: v[2] as u32,
                        position: Position {
                            margin_mode: v[1] as u8,
                            isolated_balance: v[3],
                            size: v[4],
                            funding_accumulators: [v[5], v[6], v[7]],
                        },
                    }
                })
                .collect()
        };
        accounts.insert(addr(p[0]), (p[1].parse().unwrap(), p[2].parse().unwrap(), rows));
    }
    let totals = list(f[1])
        .iter()
        .map(|e| {
            let (k, v) = e.split_once(':').unwrap();
            (k.parse().unwrap(), v.parse().unwrap())
        })
        .collect();
    let touched = list(f[2]).iter().map(|s| addr(s)).collect();
    Before { accounts, totals, touched }
}

fn format_state(before: &Before, cross: &BTreeMap<Addr, (i64, Vec<Position>)>, totals: &BTreeMap<u64, i64>, touched: &BTreeSet<Addr>) -> String {
    let accounts: Vec<String> = before
        .accounts
        .iter()
        .map(|(a, (_, count, rows))| {
            let (balance, positions) = &cross[a];
            let rows: Vec<String> = rows
                .iter()
                .zip(positions)
                .map(|(r, p)| {
                    format!(
                        "{}/{}/{}/{}/{}/{}/{}/{}",
                        r.asset, r.mode, r.leverage, p.isolated_balance, p.size,
                        p.funding_accumulators[0], p.funding_accumulators[1], p.funding_accumulators[2]
                    )
                })
                .collect();
            let rows = if rows.is_empty() { "-".to_owned() } else { rows.join(";") };
            format!("{}:{balance}:{count}:{rows}", hex(a))
        })
        .collect();
    let totals: Vec<String> = totals.iter().map(|(k, v)| format!("{k}:{v}")).collect();
    let touched: Vec<String> = touched.iter().map(hex).collect();
    let j = |v: Vec<String>| if v.is_empty() { "-".to_owned() } else { v.join(",") };
    format!("{} {} {}", j(accounts), j(totals), j(touched))
}

/// Rust's result in the vector format, through the tree ledger
/// (`compact = false`) or the compact one.
fn rust_line(line: &str, compact: bool) -> (String, String) {
    let (input, want) = line.split_once(" => ").unwrap();
    let f: Vec<&str> = input.split(' ').collect();
    assert_eq!(f.len(), 8, "{line}");
    let rates: BTreeMap<u64, f64> = list(f[1])
        .iter()
        .map(|e| {
            let (k, v) = e.split_once(':').unwrap();
            (k.parse().unwrap(), f64::from_bits(u64::from_str_radix(v, 16).unwrap()))
        })
        .collect();
    let prices: Vec<u64> = list(f[2]).iter().map(|p| p.parse().unwrap()).collect();
    let t: Vec<u8> = (0..12).map(|i| u8::from_str_radix(&f[3][2 * i..2 * i + 2], 16).unwrap()).collect();
    let word = |i: usize| u32::from_le_bytes(t[4 * i..4 * i + 4].try_into().unwrap());
    let time = Timestamp {
        date_word: NonZeroU32::new(word(0)).unwrap(),
        seconds: word(1),
        nanos: word(2),
    };
    let active = if f[4] == "*" { None } else { Some(list(f[4]).iter().map(|s| addr(s)).collect::<BTreeSet<_>>()) };
    let before = parse_accounts([f[5], f[6], f[7]]);
    let zero: BTreeSet<(Addr, u64)> = before
        .accounts
        .iter()
        .flat_map(|(a, (_, _, rows))| rows.iter().filter(|r| r.leverage == 0).map(move |r| (*a, r.asset)))
        .collect();
    let (result, cross, totals, touched) = if compact {
        let mut l = CompactFundingLedger {
            accounts: before
                .accounts
                .iter()
                .map(|(a, (c, _, rows))| {
                    (*a, Account { cross_balance: *c, positions: rows.iter().map(|r| (r.asset, r.position.clone())).collect::<VecDeque<_>>() })
                })
                .collect(),
            active_users: active,
            touched: before.touched.clone(),
            absolute_sizes: before.totals.clone(),
            zero_leverage: zero,
            leverage_users: Default::default(),
        };
        let r = l.distribute(&rates, &prices, Some(time)).unwrap();
        let cross = l.accounts.iter().map(|(a, acc)| (*a, (acc.cross_balance, acc.positions.iter().map(|(_, p)| p.clone()).collect()))).collect();
        (r, cross, l.absolute_sizes, l.touched)
    } else {
        let mut l = FundingLedger {
            accounts: before
                .accounts
                .iter()
                .map(|(a, (c, _, rows))| {
                    (*a, Account { cross_balance: *c, positions: rows.iter().map(|r| (r.asset, r.position.clone())).collect::<BTreeMap<_, _>>() })
                })
                .collect(),
            active_users: active,
            touched: before.touched.clone(),
            absolute_sizes: before.totals.clone(),
            zero_leverage: zero,
            leverage_users: Default::default(),
        };
        let r = l.distribute(&rates, &prices, Some(time)).unwrap();
        let cross = l.accounts.iter().map(|(a, acc)| (*a, (acc.cross_balance, acc.positions.values().cloned().collect()))).collect();
        (r, cross, l.absolute_sizes, l.touched)
    };
    let records: Vec<String> = result
        .records
        .iter()
        .map(|r| {
            assert_eq!(r.time, time);
            format!("{}:{}:{}:{:016x}:{}:{}", r.asset, r.payment, r.size, r.rate.to_bits(), r.notional, hex(&r.user))
        })
        .collect();
    let records = if records.is_empty() { "-".to_owned() } else { records.join(",") };
    (format!("{records} {}", format_state(&before, &cross, &totals, &touched)), want.to_owned())
}

fn failures(text: &str) -> Vec<String> {
    let mut failed = vec![];
    for line in text.lines() {
        for compact in [false, true] {
            let (got, want) = rust_line(line, compact);
            if got != want {
                failed.push(format!("{} compact {compact}\n  target {want}\n  rust   {got}", line.split(' ').next().unwrap()));
            }
        }
    }
    failed
}

#[test]
fn settlement_matches_the_target() {
    assert_eq!(VECTORS.lines().count(), 18);
    let failed = failures(VECTORS);
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    // Payments were made, in both directions.
    let payments: Vec<i64> = VECTORS
        .lines()
        .flat_map(|l| list(l.split(" => ").nth(1).unwrap().split(' ').next().unwrap()).into_iter().map(|r| r.split(':').nth(1).unwrap().parse::<i64>().unwrap()).collect::<Vec<_>>())
        .collect();
    assert!(payments.iter().any(|&p| p > 0) && payments.iter().any(|&p| p < 0));
    // Truncation in both directions: records whose notional * rate is not
    // an integer, by the sign of the product; and lines whose payments do
    // not sum to zero (the residual goes to the largest notional).
    let (mut up, mut down, mut residual) = (0, 0, 0);
    for line in VECTORS.lines() {
        let recs = list(line.split(" => ").nth(1).unwrap().split(' ').next().unwrap());
        let mut total = 0i64;
        for r in recs {
            let p: Vec<&str> = r.split(':').collect();
            let product = p[4].parse::<i64>().unwrap() as f64 * f64::from_bits(u64::from_str_radix(p[3], 16).unwrap());
            total += p[1].parse::<i64>().unwrap();
            if product.fract() != 0.0 {
                if product > 0.0 { up += 1 } else { down += 1 }
            }
        }
        residual += usize::from(total != 0);
    }
    assert_eq!((up, down, residual), (27, 21, 5));
}

#[test]
fn edited_settlement_vectors_are_detected() {
    let line = VECTORS.lines().find(|l| l.starts_with("three_assets ")).unwrap();
    let (input, want) = line.split_once(" => ").unwrap();
    let recs: Vec<&str> = want.split(' ').next().unwrap().split(',').collect();
    let rec = recs[0];
    let mut p: Vec<String> = rec.split(':').map(str::to_owned).collect();
    p[1] = (p[1].parse::<i64>().unwrap() + 1).to_string();
    let bumped = p.join(":");
    let first = input.split(' ').nth(5).unwrap().split(',').next().unwrap();
    let cross: Vec<&str> = first.splitn(3, ':').collect();
    let cross_edit = format!("{}:{}:", cross[0], cross[1].parse::<i64>().unwrap() + 1);
    let edits = [
        // A record payment one larger.
        line.replacen(rec, &bumped, 1),
        // An input cross balance one larger (the output keeps the old one).
        line.replacen(&format!("{}:{}:", cross[0], cross[1]), &cross_edit, 1),
        // The rate map emptied.
        {
            let f: Vec<&str> = input.split(' ').collect();
            line.replacen(&format!(" {} ", f[1]), " - ", 1)
        },
    ];
    for edited in edits {
        assert_ne!(edited, line);
        assert_eq!(failures(&edited).len(), 2, "{edited}");
    }
}

/// settle.py --dexes: two dexes in one begin_block. Head: name, rate map,
/// time, dex count, then per dex (` | `) prices, active set, accounts,
/// totals, touched; after `=>` per dex the records and the three fields.
/// The target settles dex 0 then dex 1, each with the whole rate map.
const DEXES: &str = include_str!("data/begin_block_settlement_dexes_115.tsv");

/// The single-dex lines of each dex of a two-dex line.
fn per_dex(line: &str) -> Vec<String> {
    let (input, want) = line.split_once(" => ").unwrap();
    let parts: Vec<&str> = input.split(" | ").collect();
    let head: Vec<&str> = parts[0].split(' ').collect();
    let outs: Vec<&str> = want.split(" | ").collect();
    let n: usize = head[3].parse().unwrap();
    assert_eq!((parts.len(), outs.len()), (n + 1, n), "{line}");
    (0..n)
        .map(|i| {
            let d: Vec<&str> = parts[i + 1].split(' ').collect();
            format!("{} {} {} {} {} {} {} {} => {}", head[0], head[1], d[0], head[2], d[1], d[2], d[3], d[4], outs[i])
        })
        .collect()
}

#[test]
fn two_dexes_match_the_target() {
    assert_eq!(DEXES.lines().count(), 4);
    let mut users_on_both = 0;
    for line in DEXES.lines() {
        let dexes = per_dex(line);
        let failed = failures(&(dexes.join("\n") + "\n"));
        assert!(failed.is_empty(), "{}", failed.join("\n"));
        // A user with positions on both dexes.
        let holders: Vec<BTreeSet<String>> = dexes
            .iter()
            .map(|l| {
                list(l.split(' ').nth(5).unwrap())
                    .iter()
                    .filter(|a| !a.ends_with(":-"))
                    .map(|a| a.split(':').next().unwrap().to_owned())
                    .collect()
            })
            .collect();
        users_on_both += usize::from(!holders[0].is_disjoint(&holders[1]));
    }
    assert!(users_on_both >= 3);
}

#[test]
fn edited_two_dex_vectors_are_detected() {
    // A record payment of dex 1 one larger.
    let line = DEXES.lines().next().unwrap();
    let dex1 = line.split(" => ").nth(1).unwrap().split(" | ").nth(1).unwrap();
    let rec = dex1.split(' ').next().unwrap().split(',').next().unwrap();
    let mut p: Vec<String> = rec.split(':').map(str::to_owned).collect();
    p[1] = (p[1].parse::<i64>().unwrap() + 1).to_string();
    let edited = line.replacen(rec, &p.join(":"), 1);
    assert_ne!(edited, line);
    assert_eq!(failures(&(per_dex(&edited).join("\n") + "\n")).len(), 2);
}
