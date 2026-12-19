//! Replays the node #115 claim writer `0x3c17fc0` cases interpreted by
//! `research/work-items/RE-004-i3913-reward-claim-emulation/verify.py` with
//! `node115_fees::reward_claim`: word `U` (+8) of each token cell moves to word `C` (+0x10).

use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};

use node115_fees::reward_claim::{Claims, Ledger, Metadata, Prices, Tracker, User};
use node115_fees::reward_rows::TokenRewards;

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
