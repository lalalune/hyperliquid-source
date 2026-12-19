//! Replays the node #115 selection records interpreted by
//! `research/work-items/RE-004-i3913-selection-trial-records/verify.py`: `0x54c2af0` and
//! `0x54c4510` run from entry to return with stored fee states (some with a fee trial) and
//! sub-account lists, and every emitted record (tag, day, state, address) is listed per case.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use node115_assets::qtys::NoopOverflowSink;
use node115_fees::daily_trial::{DailyRecord, daily_records, select_daily_state};
use node115_fees::selection::{FeeState, StakeRow, TierTables, current_state};
use node115_fees::token_settlement::{ReassessRecord, UserEntry, apply_batch};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-selection-trial-records/cases.tsv");

/// Tracker base rates `+0x68..+0x88` of the interpreted cases (`selection_emu.BASE`).
const BASE: [f64; 4] = [0.00045, 0.00015, 0.0007, 0.0004];
const USER: [u8; 20] = [0x11; 20];

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn address(text: &str) -> [u8; 20] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn float(text: &str) -> f64 {
    f64::from_bits(hex(text))
}

/// `r0..r3,level,factor,date,q0..q3,s0..s3` as written by `encode_state`.
fn state(text: &str) -> Option<FeeState> {
    if text == "-" {
        return None;
    }
    let w: Vec<&str> = text.split(',').collect();
    assert_eq!(w.len(), 15);
    let words: [f64; 8] = std::array::from_fn(|i| float(w[7 + i]));
    Some(FeeState {
        rates: std::array::from_fn(|i| float(w[i])),
        level: float(w[4]),
        factor: float(w[5]),
        trial: NonZeroU32::new(hex(w[6]) as u32).map(|date| (date, words)),
    })
}

fn encode(record: &DailyRecord) -> String {
    let s = &record.state;
    let rates: Vec<String> = s
        .rates
        .iter()
        .map(|r| format!("{:x}", r.to_bits()))
        .collect();
    let (date, trial) = match s.trial {
        Some((date, words)) => (
            date.get(),
            words
                .iter()
                .map(|w| format!("{:x}", w.to_bits()))
                .collect::<Vec<_>>()
                .join(","),
        ),
        None => (0, "-".to_string()),
    };
    let user: String = record.user.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}/{:x}/{}/{}/{:x}/{:x}/{:x}/{}",
        record.tag,
        record.day,
        user,
        rates.join(","),
        s.level.to_bits(),
        s.factor.to_bits(),
        date,
        trial
    )
}

struct Case {
    label: String,
    day: u32,
    stake: Vec<StakeRow>,
    stored: BTreeMap<[u8; 20], FeeState>,
    subs: Vec<[u8; 20]>,
    records: Vec<String>,
}

fn cases() -> Vec<Case> {
    CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 6, "{line}");
            let stake = if f[2] == "-" {
                Vec::new()
            } else {
                f[2].split(';')
                    .map(|row| {
                        let (threshold, discount) = row.split_once(':').unwrap();
                        StakeRow {
                            bps_of_max_supply_staked: float(threshold),
                            discount: float(discount),
                        }
                    })
                    .collect()
            };
            let mut stored = BTreeMap::new();
            if let Some(s) = state(f[3]) {
                stored.insert(USER, s);
            }
            let mut subs = Vec::new();
            if f[4] != "-" {
                for item in f[4].split(';') {
                    let (a, s) = item.split_once('=').unwrap();
                    let a = address(a);
                    subs.push(a);
                    if let Some(s) = state(s) {
                        stored.insert(a, s);
                    }
                }
            }
            let records = if f[5] == "-" {
                Vec::new()
            } else {
                f[5].split(';').map(str::to_string).collect()
            };
            Case {
                label: f[0].to_string(),
                day: hex(f[1]) as u32,
                stake,
                stored,
                subs,
                records,
            }
        })
        .collect()
}

fn model(case: &Case) -> Vec<DailyRecord> {
    let tables = TierTables {
        base: BASE,
        vip: &[],
        mm: &[],
        stake: &case.stake,
    };
    let current = |a: &[u8; 20]| current_state(BASE, a, case.stored.get(a));
    // The harness gives zero volume lanes and no staking: level 0.0 (0x54c3769..0x54c377c).
    let selection = select_daily_state(
        &tables,
        (0, 0),
        0,
        0.0,
        &current(&USER),
        case.day,
        &mut NoopOverflowSink,
    );
    daily_records(&selection, USER, &case.subs, current)
}

#[test]
fn daily_records_replay_the_interpreted_selection() {
    let cases = cases();
    assert_eq!(cases.len(), 32);
    let mut by_tag = [0usize; 3];
    for case in &cases {
        let got: Vec<String> = model(case).iter().map(encode).collect();
        assert_eq!(got, case.records, "{}", case.label);
        for r in &case.records {
            by_tag[r[..1].parse::<usize>().unwrap()] += 1;
        }
    }
    assert_eq!(by_tag, [6, 8, 23]);
}

/// Feeds each case's records to the reassess apply loop (`token_settlement::apply_batch`,
/// RE-004-i3913-daily-ledger-settlement): with ledger word `T` of token 0 set to 1,000 per
/// account, an expired trial (tag 0) moves `T` into the collected total, a trial that is no
/// longer beneficial (tag 1) returns it to `U`, and a retained or absent trial (tag 2) leaves it.
#[test]
fn trial_records_drive_the_daily_ledger_settlement() {
    let mut seen = [false; 3];
    for case in cases() {
        let records = model(&case);
        let accounts: Vec<[u8; 20]> = case.subs.iter().copied().chain([USER]).collect();
        let mut users: Vec<([u8; 20], UserEntry)> = accounts
            .iter()
            .map(|&a| {
                let mut entry = UserEntry::default();
                entry.tokens.entry(0).t = 1_000;
                (a, entry)
            })
            .collect();
        let batch: Vec<ReassessRecord> = records
            .iter()
            .map(|r| ReassessRecord {
                tag: r.tag,
                l: r.day,
                fee_state: [0; 15],
                user: r.user,
            })
            .collect();
        let total = apply_batch(&mut users, &batch, 0, &mut NoopOverflowSink);
        let mut expected_total = 0;
        for (a, entry) in &mut users {
            let record = records.iter().find(|r| r.user == *a);
            let cell = *entry.tokens.entry(0);
            match record.map(|r| r.tag) {
                Some(0) => {
                    expected_total += 1_000;
                    assert_eq!(
                        (cell.u, cell.t, entry.l),
                        (0, 0, case.day),
                        "{}",
                        case.label
                    );
                }
                Some(1) => assert_eq!(
                    (cell.u, cell.t, entry.l),
                    (1_000, 0, case.day),
                    "{}",
                    case.label
                ),
                _ => assert_eq!((cell.u, cell.t, entry.l), (0, 1_000, 0), "{}", case.label),
            }
            if let Some(r) = record {
                seen[r.tag as usize] = true;
            }
        }
        assert_eq!(total, expected_total, "{}", case.label);
    }
    assert_eq!(seen, [true; 3]);
}
