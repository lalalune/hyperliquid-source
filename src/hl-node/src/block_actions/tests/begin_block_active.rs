// SPDX-License-Identifier: MIT
//! RE-008 #3919. Blocks of `hl-node` on the positions and orders of the whole
//! runs of begin_block 0x54a9c70 in RE-008-i3919-begin-block-active-run.
use super::*;
use exchange::action_dispatch::schedule_cancel::{Entry, Moment};

const VECTORS: &str = include_str!("../../../../exchange/tests/data/begin_block_active_115.tsv");
/// The begin-block world has 25 seconds. The orders are placed in the bucket before.
const NOW: u64 = 1_704_067_225_000;

pub(super) fn user(name: &str) -> Address {
    [[0x91, 0x23, 0x57, 0x42, 0x05, 0xe7]["ABCDEF".find(name).unwrap()]; 20]
}

fn list(text: &str) -> impl Iterator<Item = &str> {
    text.split(',').filter(|v| *v != "-")
}

pub(super) fn number(text: &str) -> u64 {
    text.parse().unwrap()
}

/// The state that both have, from the last lines of a run.
pub(super) fn target(lines: &[&str]) -> Vec<String> {
    let last = lines.iter().rposition(|l| l.starts_with("book ")).unwrap();
    let mut out: Vec<String> = lines[last..]
        .iter()
        .filter_map(|line| {
            let f: Vec<_> = line.split(' ').collect();
            Some(match f[0] {
                "book" => format!("book {} {}", f[1], f[3]),
                "level" => {
                    let orders = f[5..].iter().map(|o| o.split(',').take(3).collect::<Vec<_>>().join(","));
                    format!("level {} {} {}", f[1], f[2], orders.collect::<Vec<_>>().join(" "))
                }
                "user" if f[1].len() == 1 => {
                    format!("user {} {} {} {}", f[1], f[2], f[5], if f[6] == "-" { "0" } else { f[6] })
                }
                "index" => format!("index {} {}", f[1], f[2]),
                "house" => format!("recent {}", f[2]),
                "samples" => line.to_string(),
                _ => return None,
            })
        })
        .collect();
    out.sort();
    out
}

/// The target lines leave out an account that has its first balance only.
pub(super) fn state(ledgers: &Ledgers, users: &str, cash: i64) -> Vec<String> {
    let (perps, book) = (&ledgers.perps, ledgers.books.get(&0).unwrap());
    let trading = perps.trading.as_ref().unwrap();
    let orders = book.open_orders();
    let mut out = vec![format!("book {} {}", perps.next_order_id, orders.iter().map(|o| o.sz.0).sum::<u64>())];
    let name = |who: &Address| users.chars().find(|c| user(&c.to_string()) == *who).unwrap();
    for side in [Side::Bid, Side::Ask] {
        for level in book.l2_levels(side, usize::MAX) {
            let here = orders.iter().filter(|o| (o.side, o.limit_px) == (side, level.px));
            let rows: Vec<_> = here.map(|o| format!("{},{},{}", o.oid, name(&o.user), o.sz.0)).collect();
            out.push(format!("level {} {} {}", side.as_u8(), level.px.0, rows.join(" ")));
        }
    }
    for c in users.chars() {
        let who = user(&c.to_string());
        let size = trading.position(&who, 0).map_or(0, |held| held.size);
        let open = orders.iter().filter(|o| o.user == who).count();
        if (perps.balances[&who], open, size) != (cash, 0, 0) {
            out.push(format!("user {c} {} {open} {size}", perps.balances[&who]));
        }
        if perps.reserved_margin(&who) != 0 {
            out.push(format!("index {c} {}", perps.reserved_margin(&who)));
        }
    }
    out.push(format!("recent {}", trading.recent_oi(0)));
    let samples = trading.funding.as_ref().unwrap().samples(0).iter().map(|v| format!("{:016x}", v.to_bits()));
    let samples = samples.collect::<Vec<_>>().join(",");
    out.push(format!("samples 0 {}", if samples.is_empty() { "-" } else { &samples }));
    out.sort();
    out
}

const NEVER: BucketGuard = BucketGuard { bucket_millis: 1_000, last_bucket: u64::MAX };

/// The market of the target runs. Each account of `users` has `cash`, and no guard is due.
pub(super) fn market(users: &str, cash: i64) -> Ledgers {
    let mut ledgers = Ledgers::new(ChainName::Testnet);
    ledgers.begin_block.bucket_millis = 10_000;
    let perps = &mut ledgers.perps;
    perps.markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 50,
        oracle_px: 50_000,
        mark_px: 50_000,
    });
    let margin = MarginTier { lower_bound: 0, max_leverage: 25, maintenance_deduction: 0 };
    perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
    perps.price_band = 0.25;
    perps.next_order_id = 100;
    perps.balances = users.chars().map(|c| (user(&c.to_string()), cash)).collect();
    let terms = TradeTerms {
        fee_rates: [0.00045, 0.00015],
        quote_price: 1.0,
        fee_shares: vec![],
        fee_remainder: [254; 20],
        max_withdraw_leverage: 10,
    };
    let mut trading = Trading::new(terms, NEVER, NEVER);
    trading.funding = Some(Funding::new(NEVER, 10_000_000, false, 0.0005));
    perps.trading = Some(trading);
    ledgers
}

/// The block of a run, or `None` if it has what `hl-node` does not do.
fn run(lines: &[&str]) -> Option<Vec<String>> {
    let head: Vec<_> = lines[0].split(' ').collect();
    let (users, cash) = (head[2], head[3].parse().unwrap());
    let begin = lines.iter().find_map(|l| l.strip_prefix("> begin ")).unwrap();
    let [price, at_cap, deadlines, samples, due] = begin.split(' ').collect::<Vec<_>>().try_into().unwrap();
    if lines.iter().any(|l| l.starts_with("> modify")) {
        return None;
    }

    let mut ledgers = market(users, cash);
    let place = |(i, line): (usize, &&str)| {
        let f: Vec<_> = line.split(' ').collect();
        (user(f[2]), NOW - 10_000 + i as u64, order(f[3] == "0", number(f[4]), number(f[5])))
    };
    let rows: Vec<_> = lines.iter().filter(|l| l.starts_with("> place")).enumerate().map(place).collect();
    let results = at(&mut ledgers, NOW - 10_000, rows);
    assert!(results.iter().all(|r| matches!(r, ActionResult::Placed(rows) if rows[0].is_ok())), "{results:?}");

    let perps = &mut ledgers.perps;
    (perps.markets[0].oracle_px, perps.markets[0].mark_px) = (number(price), number(price));
    let guard = |step| if list(due).any(|d| d == step) { BucketGuard::new(1_000) } else { NEVER };
    let trading = perps.trading.as_mut().unwrap();
    trading.recent_oi_guard = guard("reset_recent_ois");
    trading.funding_guard = guard("distribute_funding");
    let mut funding = Funding::new(guard("update_funding_rates"), 10_000_000, false, 0.0005);
    let values = list(samples).map(|v| f64::from_bits(u64::from_str_radix(v, 16).unwrap()));
    funding.samples.insert(0, values.collect());
    trading.funding = Some(funding);
    let caps = &mut ledgers.perps.oi_caps;
    caps.markets = if at_cap == "1" { [0].into() } else { [].into() };
    caps.cancel_guard = guard("cancel_aggressive_orders_at_oi_cap");
    for d in list(deadlines) {
        let deadline = Moment::from_unix_millis(NOW - 25_000 + 1_000 * number(&d[1..]));
        ledgers.scheduled_cancels.entries.insert(user(&d[..1]), Entry { fired_count: 0, deadline });
    }
    at(&mut ledgers, NOW, vec![]);
    Some(state(&ledgers, users, cash))
}

fn scenarios() -> Vec<Vec<&'static str>> {
    let mut out: Vec<Vec<&str>> = vec![];
    for line in VECTORS.lines() {
        if line.starts_with("scenario ") {
            out.push(vec![]);
        }
        out.last_mut().unwrap().push(line);
    }
    out
}

/// The funding, the samples, the cancels at a cap, the due cancels and the recent open interest of
/// one block give the balances, orders and margins that the target gives.
#[test]
fn a_block_begins_as_the_target_does_on_positions_and_orders() {
    let mut names = vec![];
    for lines in scenarios() {
        if let Some(ours) = run(&lines) {
            assert_eq!(ours, target(&lines), "{}", lines[0]);
            names.push(lines[0].split(' ').nth(1).unwrap());
        }
    }
    let expected = [
        "quiet", "funding", "funding-negative", "funding-no-samples", "sample", "sample-low-oracle",
        "cap-not-reached", "cap-bids", "cap-asks", "cap-bids-at-1%", "cap-asks-at-1%", "cap-users",
        "deadlines", "recent-interest", "all",
    ];
    assert_eq!(names, expected);
}

/// Another input gives another state.
#[test]
fn a_changed_input_of_the_block_is_detected() {
    for (name, from, to) in [
        ("funding", "3f50624dd2f1a9fc", "3f60624dd2f1a9fc"),
        ("funding-negative", "begin 49400", "begin 50000"),
        ("sample-low-oracle", "begin 49400", "begin 49500"),
        ("cap-not-reached", " 0 - -", " 1 - -"),
        ("cap-bids-at-1%", "begin 49000", "begin 49001"),
        ("cap-asks-at-1%", "begin 51000", "begin 50999"),
        ("cap-users", "cancel_aggressive_orders_at_oi_cap", "-"),
        ("deadlines", "F26", "F25"),
        ("recent-interest", "reset_recent_ois", "-"),
    ] {
        let mut lines = scenarios().into_iter().find(|l| l[0].split(' ').nth(1) == Some(name)).unwrap();
        let at = lines.iter().position(|l| l.starts_with("> begin")).unwrap();
        let edited = lines[at].replace(from, to);
        assert_ne!(edited, lines[at]);
        lines[at] = &edited;
        assert_ne!(run(&lines).unwrap(), target(&lines), "{name}");
    }
}
