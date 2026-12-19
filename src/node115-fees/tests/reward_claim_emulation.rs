//! Replays the node #115 claim writer `0x3c17fc0` cases interpreted by
//! `research/work-items/RE-004-i3913-reward-claim-emulation/verify.py` with
//! `node115_fees::reward_claim`: word `U` (+8) of each token cell moves to word `C` (+0x10).
//! The same cases run through `FeeUsers::claim_rewards` on the ledger that the fill and the
//! daily settlement write, comparing all six words and the reports.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind};

use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::fill_settlement::{ClaimFault, FeeUsers, FillQuoteRecord, settle_perp_fill};
use node115_fees::reward_claim::{Claims, Ledger, Metadata, Prices, Tracker, User};
use node115_fees::reward_rows::TokenRewards;
use node115_fees::token_settlement::{ReassessRecord, TokenStates, UserEntry, apply_batch};
use node115_fees::token_state::UserTokenState;

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-reward-claim-emulation/cases.tsv");
const USER: [u8; 20] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
];

type Row = (u64, u64, u64);

struct Case {
    label: String,
    present: bool,
    meta: Vec<(u8, u8)>,
    tree: bool,
    before: Vec<Row>,
    result: String,
    claims: Vec<(u64, u64)>,
    after: Vec<Row>,
    reports: usize,
}

fn pairs(field: &str) -> Vec<Vec<u64>> {
    if field == "-" {
        return Vec::new();
    }
    field
        .split(',')
        .map(|item| item.split(':').map(|n| n.parse().unwrap()).collect())
        .collect()
}

fn rows(field: &str) -> Vec<Row> {
    pairs(field)
        .into_iter()
        .map(|v| (v[0], v[1], v[2]))
        .collect()
}

fn cases() -> Vec<Case> {
    CASES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 9, "{line}");
            Case {
                label: f[0].to_owned(),
                present: f[1] == "1",
                meta: pairs(f[2])
                    .into_iter()
                    .map(|v| (v[0] as u8, v[1] as u8))
                    .collect(),
                tree: f[3] == "tree",
                before: rows(f[4]),
                result: f[5].to_owned(),
                claims: pairs(f[6]).into_iter().map(|v| (v[0], v[1])).collect(),
                after: rows(f[7]),
                reports: f[8].parse().unwrap(),
            }
        })
        .collect()
}

fn cell(pending: u64, claimed: u64) -> TokenRewards {
    let mut cell = TokenRewards::default();
    cell.pending = pending;
    cell.claimed = claimed;
    cell
}

fn tracker(case: &Case) -> Tracker {
    let mut tracker = Tracker::default();
    if case.present {
        let ledger = if case.tree {
            Ledger::Tree(
                case.before
                    .iter()
                    .map(|&(k, u, c)| (k, cell(u, c)))
                    .collect::<BTreeMap<_, _>>(),
            )
        } else {
            Ledger::Deque(
                case.before
                    .iter()
                    .map(|&(k, u, c)| (k, cell(u, c)))
                    .collect::<VecDeque<_>>(),
            )
        };
        tracker.users.insert(USER, User::new(ledger));
    }
    tracker
}

fn prices(case: &Case) -> Prices {
    Prices(
        case.meta
            .iter()
            .map(|&(decimals, width)| Metadata { decimals, width })
            .collect(),
    )
}

/// (key, U, C) in iteration order: deque order, or ascending keys for the tree.
fn stored(tracker: &Tracker) -> Vec<Row> {
    match tracker.users.get(&USER).map(|user| &user.ledger) {
        None => Vec::new(),
        Some(Ledger::Deque(d)) => d.iter().map(|(k, v)| (*k, v.pending, v.claimed)).collect(),
        Some(Ledger::Tree(t)) => t.iter().map(|(k, v)| (*k, v.pending, v.claimed)).collect(),
    }
}

fn result(claims: &Claims) -> (String, Vec<(u64, u64)>) {
    match claims {
        Claims::Empty => ("0xaa".to_owned(), Vec::new()),
        Claims::Dust => ("0xab".to_owned(), Vec::new()),
        Claims::Paid(rows) => ("0x1a2".to_owned(), rows.clone()),
    }
}

fn claim(tracker: &mut Tracker, prices: &Prices) -> Option<Claims> {
    catch_unwind(AssertUnwindSafe(|| tracker.claim_rewards(&USER, prices))).ok()
}

#[test]
fn claim_rewards_replays_the_interpreted_writer() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let cases = cases();
    assert_eq!(cases.len(), 19);
    let mut panics = 0;
    for case in &cases {
        let mut tracker = tracker(case);
        let prices = prices(case);
        let got = claim(&mut tracker, &prices);
        match got {
            None => {
                panics += 1;
                assert_eq!(case.result, "panic", "{}", case.label);
            }
            Some(claims) => {
                let (tag, rows) = result(&claims);
                assert_eq!(tag, case.result, "{}", case.label);
                assert_eq!(rows, case.claims, "{}", case.label);
            }
        }
        // Writes made before a panic stay (no rollback), as in the interpreted ledger.
        assert_eq!(stored(&tracker), case.after, "{}", case.label);
    }
    std::panic::set_hook(default_hook);
    assert_eq!(panics, 4);
}

#[test]
fn every_claim_moves_u_into_c_once() {
    for case in cases().iter().filter(|c| c.result == "0x1a2") {
        let mut tracker = tracker(case);
        let prices = prices(case);
        let Claims::Paid(paid) = tracker.claim_rewards(&USER, &prices) else {
            panic!("{}", case.label)
        };
        for &(key, amount) in &paid {
            let before = case.before.iter().find(|r| r.0 == key).unwrap();
            let after = stored(&tracker).into_iter().find(|r| r.0 == key).unwrap();
            assert_eq!((before.1, after.1), (amount, 0), "{}", case.label);
            assert_eq!(after.2, before.2.saturating_add(amount), "{}", case.label);
        }
        // A second claim finds only the rows the first one left: dust or nothing.
        let again = tracker.claim_rewards(&USER, &prices);
        let left = stored(&tracker).iter().any(|r| r.1 != 0);
        assert_eq!(
            again,
            if left { Claims::Dust } else { Claims::Empty },
            "{}",
            case.label
        );
    }
}

#[derive(Default)]
struct Count(usize);

impl OverflowSink for Count {
    fn report(&mut self, kind: OverflowKind) {
        assert_eq!(kind, OverflowKind::UnsignedAdd);
        self.0 += 1;
    }
}

/// Words `V`, `r`, `F`, `T` of the fixture cells (`rl.filler` of the referral-ledger packet).
fn filler(key: u64, word: u64) -> u64 {
    key.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(word * 0x123_4567)
}

fn words(key: u64, u: u64, c: u64) -> UserTokenState {
    UserTokenState::from_words([
        filler(key, 0),
        u,
        c,
        filler(key, 3),
        filler(key, 4),
        filler(key, 5),
    ])
}

const OTHER: [u8; 20] = [0x41; 20];

fn fee_users(case: &Case) -> FeeUsers {
    let mut fees = FeeUsers::default();
    fees.users.push((OTHER, UserEntry::default()));
    if case.present {
        let cells = case.before.iter().map(|&(k, u, c)| (k, words(k, u, c)));
        let tokens = if case.tree {
            TokenStates::Tree(cells.collect())
        } else {
            TokenStates::Deque(cells.collect())
        };
        fees.users.push((
            USER,
            UserEntry {
                tokens,
                ..UserEntry::default()
            },
        ));
    }
    fees
}

#[test]
fn fee_users_claim_replays_every_word_and_report() {
    for case in &cases() {
        let mut fees = fee_users(case);
        let mut sink = Count::default();
        let got = fees.claim_rewards(USER, &prices(case), &mut sink);
        match got {
            Err(ClaimFault) => assert_eq!(case.result, "panic", "{}", case.label),
            Ok(claims) => {
                let (tag, rows) = result(&claims);
                assert_eq!(tag, case.result, "{}", case.label);
                assert_eq!(rows, case.claims, "{}", case.label);
            }
        }
        assert_eq!(sink.0, case.reports, "{}", case.label);
        assert_eq!(
            fees.users.len(),
            1 + usize::from(case.present),
            "{}",
            case.label
        );
        assert_eq!(
            fees.users[0],
            (OTHER, UserEntry::default()),
            "{}",
            case.label
        );
        let after: Vec<(u64, UserTokenState)> = fees
            .users
            .get(1)
            .map(|(_, entry)| match &entry.tokens {
                TokenStates::Deque(ring) => ring.iter().copied().collect(),
                TokenStates::Tree(tree) => tree.iter().map(|(k, v)| (*k, *v)).collect(),
            })
            .unwrap_or_default();
        let want: Vec<(u64, UserTokenState)> = case
            .after
            .iter()
            .map(|&(k, u, c)| (k, words(k, u, c)))
            .collect();
        assert_eq!(after, want, "{}", case.label);
    }
}

/// A perp fill in a fee trial holds 100 x the surcharge in `T`; a tag-1 daily record moves it
/// to `U`; the claim moves `U` to `C` once it reaches the floor of token 0 (here 1e8).
#[test]
fn trial_surcharge_reaches_c_through_the_daily_record_and_the_claim() {
    let user = [6; 20];
    let prices = Prices(vec![Metadata {
        decimals: 8,
        width: 8,
    }]);
    let quote = FillQuoteRecord {
        tag: 0,
        referral_amount: 0,
        referrer: [0; 20],
        builder: None,
        debit: 1_000_000,
        rebate: 0,
        trial: 500_000,
    };
    let record = ReassessRecord {
        tag: 1,
        l: 1,
        fee_state: [0; 15],
        user,
    };
    let mut fees = FeeUsers::default();
    let mut sink = Count::default();
    let mut day = |fees: &mut FeeUsers| {
        settle_perp_fill(fees, user, 0, &quote, 0, &mut sink).unwrap();
        assert_eq!(fees.cell(user, 0).t, 50_000_000);
        assert_eq!(
            apply_batch(&mut fees.users, std::slice::from_ref(&record), 0, &mut sink),
            0
        );
    };
    day(&mut fees);
    let mut sink = Count::default();
    assert_eq!(
        fees.claim_rewards(user, &prices, &mut sink),
        Ok(Claims::Dust)
    );
    assert_eq!(
        (fees.cell(user, 0).u, fees.cell(user, 0).c),
        (50_000_000, 0)
    );
    let mut sink2 = Count::default();
    settle_perp_fill(&mut fees, user, 0, &quote, 0, &mut sink2).unwrap();
    assert_eq!(apply_batch(&mut fees.users, &[record], 0, &mut sink2), 0);
    assert_eq!(
        fees.claim_rewards(user, &prices, &mut sink),
        Ok(Claims::Paid(vec![(0, 100_000_000)]))
    );
    let cell = *fees.cell(user, 0);
    assert_eq!((cell.u, cell.c, cell.t), (0, 100_000_000, 0));
    assert_eq!(
        fees.claim_rewards(user, &prices, &mut sink),
        Ok(Claims::Empty)
    );
    assert_eq!(
        fees.claim_rewards([7; 20], &prices, &mut sink),
        Ok(Claims::Empty)
    );
    assert_eq!(sink.0, 0);
}
