//! Replays the node #115 perp fill fee settlement interpreted by
//! `research/work-items/RE-004-i3913-perp-fill-trial-ledger/verify.py`: `0x44896f0` from entry to
//! return with `0x3c1a3f0`, `0x46a6860`, `0x3c1ae50` and `0x3c1a250` as target code.

use std::collections::{BTreeMap, VecDeque};

use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::credit::SecondarySplitRow;
use node115_fees::fill_settlement::{FeeUsers, FillQuoteRecord, settle_perp_fill};
use node115_fees::token_settlement::{
    Address, ReassessRecord, TokenStates, UserEntry, apply_batch, credit_collected,
};
use node115_fees::token_state::UserTokenState;

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-perp-fill-trial-ledger/cases.tsv");

/// Per user: address, ledger kind and rows in key order.
type Users = Vec<(Address, String, Vec<(u64, UserTokenState)>)>;

#[derive(Default)]
struct Log(Vec<OverflowKind>);

impl OverflowSink for Log {
    fn report(&mut self, kind: OverflowKind) {
        self.0.push(kind);
    }
}

fn address(text: &str) -> Address {
    let bytes: Vec<u8> = (0..20)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Decodes the 0x88-byte side record by the offsets `0x44896f0` reads.
fn record(hex: &str, shares: &str) -> FillQuoteRecord {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert_eq!(bytes.len(), 0x88);
    let rows: Vec<SecondarySplitRow> = if shares == "-" {
        Vec::new()
    } else {
        shares
            .split(',')
            .map(|row| {
                let (numerator, recipient) = row.split_once(':').unwrap();
                SecondarySplitRow {
                    numerator: numerator.parse().unwrap(),
                    recipient: address(recipient),
                }
            })
            .collect()
    };
    let builder = (word(&bytes, 0x28) != 1 << 63).then(|| {
        assert_eq!(word(&bytes, 0x38) as usize, rows.len(), "share count");
        (
            rows,
            word(&bytes, 0x40),
            bytes[0x48..0x5c].try_into().unwrap(),
        )
    });
    FillQuoteRecord {
        tag: word(&bytes, 0),
        referral_amount: word(&bytes, 8),
        referrer: bytes[0x10..0x24].try_into().unwrap(),
        builder,
        debit: word(&bytes, 0x60),
        rebate: word(&bytes, 0x68),
        trial: word(&bytes, 0x70),
    }
}

fn rows(text: &str) -> Vec<(u64, UserTokenState)> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|row| {
            let w: Vec<u64> = row.split(':').map(|n| n.parse().unwrap()).collect();
            let words: [u64; 6] = w[1..].try_into().unwrap();
            (w[0], UserTokenState::from_words(words))
        })
        .collect()
}

fn users(text: &str) -> Users {
    text.split(';')
        .map(|entry| {
            let (user, ledger) = entry.split_once('=').unwrap();
            let (kind, body) = ledger.split_once('/').unwrap();
            (address(user), kind.to_string(), rows(body))
        })
        .collect()
}

fn ledger(kind: &str, rows: Vec<(u64, UserTokenState)>) -> TokenStates {
    match kind {
        "deque" => TokenStates::Deque(rows.into_iter().collect::<VecDeque<_>>()),
        "tree" => TokenStates::Tree(rows.into_iter().collect::<BTreeMap<_, _>>()),
        other => panic!("ledger kind {other}"),
    }
}

fn location(kind: OverflowKind, extra: bool) -> &'static str {
    match (kind, extra) {
        (OverflowKind::UnsignedAdd, true) => "0x6493948",
        (OverflowKind::UnsignedAdd, false) => "0x6487460",
        (OverflowKind::UnsignedSub, _) => "0x6487478",
        (other, _) => panic!("unexpected report {other:?}"),
    }
}

struct Case {
    label: String,
    user: Address,
    token: u64,
    extra: u64,
    quote: FillQuoteRecord,
    outcome: String,
    reports: String,
    before: Users,
    after: Users,
    second: BTreeMap<(Address, u64), u64>,
}

fn cases() -> Vec<Case> {
    CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 12, "{line}");
            let second = if f[11] == "-" {
                BTreeMap::new()
            } else {
                f[11]
                    .split(',')
                    .map(|e| {
                        let p: Vec<&str> = e.split(':').collect();
                        (
                            (address(p[0]), p[1].parse().unwrap()),
                            p[2].parse().unwrap(),
                        )
                    })
                    .collect()
            };
            Case {
                label: f[0].to_string(),
                user: address(f[2]),
                token: f[3].parse().unwrap(),
                extra: f[4].parse().unwrap(),
                quote: record(f[5], f[6]),
                outcome: f[7].to_string(),
                reports: f[8].to_string(),
                before: users(f[9]),
                after: users(f[10]),
                second,
            }
        })
        .collect()
}

fn run(case: &Case) -> (FeeUsers, String, String) {
    let mut fees = FeeUsers::default();
    for (user, kind, rows) in &case.before {
        let entry = UserEntry {
            tokens: ledger(kind, rows.clone()),
            ..UserEntry::default()
        };
        fees.users.push((*user, entry));
    }
    // The extra credit is the first cell write; a report there carries its own Location.
    let mut sink = Log::default();
    let v_before = fees.cell_peek(case.user, case.token);
    let result = settle_perp_fill(
        &mut fees,
        case.user,
        case.token,
        &case.quote,
        case.extra,
        &mut sink,
    );
    let extra_report = v_before.is_some_and(|v| v.checked_add(case.extra).is_none());
    let reports: Vec<&str> = sink
        .0
        .iter()
        .enumerate()
        .map(|(i, kind)| location(*kind, i == 0 && extra_report))
        .collect();
    let outcome = match result {
        Ok(_) => "ok",
        Err(_) => "panic",
    };
    let reports = if reports.is_empty() {
        "-".to_string()
    } else {
        reports.join(",")
    };
    (fees, outcome.to_string(), reports)
}

trait Peek {
    fn cell_peek(&self, user: Address, token: u64) -> Option<u64>;
}

impl Peek for FeeUsers {
    fn cell_peek(&self, user: Address, token: u64) -> Option<u64> {
        let (_, entry) = self.users.iter().find(|(a, _)| *a == user)?;
        entry
            .tokens
            .rows()
            .into_iter()
            .find(|(k, _)| *k == token)
            .map(|(_, cell)| cell.v)
    }
}

fn check(case: &Case, fees: &FeeUsers, outcome: &str, reports: &str) -> Result<(), String> {
    if outcome != case.outcome {
        return Err(format!("{}: outcome {outcome}", case.label));
    }
    if reports != case.reports {
        return Err(format!(
            "{}: reports {reports} vs {}",
            case.label, case.reports
        ));
    }
    for (user, kind, rows) in &case.after {
        let (_, entry) = fees
            .users
            .iter()
            .find(|(a, _)| a == user)
            .ok_or_else(|| format!("{}: user missing", case.label))?;
        let got_kind = if entry.tokens.is_tree() {
            "tree"
        } else {
            "deque"
        };
        if got_kind != kind {
            return Err(format!("{}: kind {got_kind} vs {kind}", case.label));
        }
        if &entry.tokens.rows() != rows {
            return Err(format!("{}: rows of {:02x?}", case.label, &user[..2]));
        }
    }
    if fees.users.len() != case.after.len() {
        return Err(format!("{}: users added", case.label));
    }
    if fees.collected_builder_fees != case.second {
        return Err(format!("{}: second map", case.label));
    }
    Ok(())
}

#[test]
fn settle_perp_fill_replays_the_interpreted_writer() {
    let cases = cases();
    assert_eq!(cases.len(), 26);
    for case in &cases {
        let (fees, outcome, reports) = run(case);
        check(case, &fees, &outcome, &reports).unwrap();
    }
}

#[test]
fn quote_cases_carry_the_trial_surcharge_into_t() {
    let cases = cases();
    let quoted: Vec<&Case> = cases
        .iter()
        .filter(|c| c.label.starts_with("quote: "))
        .collect();
    assert_eq!(quoted.len(), 5);
    for case in quoted {
        let (fees, _, _) = run(case);
        let before = case
            .before
            .iter()
            .find(|(a, _, _)| *a == case.user)
            .unwrap();
        let old_t = before.2.iter().find(|(k, _)| *k == 0).unwrap().1.t;
        let new_t = fees.cell_peek_t(case.user);
        assert_eq!(new_t - old_t, 100 * case.quote.trial, "{}", case.label);
    }
}

trait PeekT {
    fn cell_peek_t(&self, user: Address) -> u64;
}

impl PeekT for FeeUsers {
    fn cell_peek_t(&self, user: Address) -> u64 {
        let (_, entry) = self.users.iter().find(|(a, _)| *a == user).unwrap();
        entry
            .tokens
            .rows()
            .into_iter()
            .find(|(k, _)| *k == 0)
            .unwrap()
            .1
            .t
    }
}

/// The interpreted trial fill followed by the daily settlement interpreted in
/// `RE-004-i3913-daily-ledger-settlement`: tag 1 returns the held surcharge to `U`, tag 0 moves
/// it to `token_fees_collected`, tag 2 keeps it.
#[test]
fn held_trial_surcharge_is_settled_by_the_daily_records() {
    let cases = cases();
    let case = cases
        .iter()
        .find(|c| c.label == "quote: trial, referred")
        .unwrap();
    for tag in [0u8, 1, 2] {
        let (mut fees, _, _) = run(case);
        let held = fees.cell_peek_t(case.user);
        let before = *fees.cell(case.user, 0);
        let mut sink = Log::default();
        let record = ReassessRecord {
            tag,
            l: 20_001,
            fee_state: [0; 15],
            user: case.user,
        };
        let total = apply_batch(&mut fees.users, &[record], 0, &mut sink);
        let mut collected = BTreeMap::new();
        credit_collected(&mut collected, total, &mut sink);
        let cell = *fees.cell(case.user, 0);
        match tag {
            1 => {
                assert_eq!((cell.u, cell.t), (before.u + held, 0));
                assert!(collected.is_empty());
            }
            0 => {
                assert_eq!((cell.u, cell.t), (before.u, 0));
                assert_eq!(collected, BTreeMap::from([(0, held)]));
            }
            _ => {
                assert_eq!(cell, before);
                assert!(collected.is_empty());
            }
        }
    }
}
