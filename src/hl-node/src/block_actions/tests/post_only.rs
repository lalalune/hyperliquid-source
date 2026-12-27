// SPDX-License-Identifier: MIT
//! RE-010 #3919. The post-only period against the interpreted code of #115 in
//! RE-010-i3919-post-only-period.
use super::begin_block_active::{market, number, user};
use super::*;

const VECTORS: &str = include_str!("../../../../exchange/tests/data/post_only_period_115.tsv");
/// 2024-01-02.
const DAY: u64 = 1_704_153_600_000;

fn rows(name: &str) -> impl Iterator<Item = Vec<&'static str>> {
    VECTORS.lines().map(|line| line.split('\t').collect::<Vec<_>>()).filter(move |f| f[0] == name).map(|f| f[1..].to_vec())
}

fn words(text: &str) -> [u32; 3] {
    text.split('/').map(|word| word.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap()
}

fn time(text: &str) -> ExchangeTime {
    ExchangeTime::from_words(words(text)).unwrap()
}

/// A block of these steps `ms` after the begin of the day.
fn block(ledgers: &mut Ledgers, chain: ChainName, (ms, ns, height): (u64, u32, u64), steps: Vec<(Address, Step)>) -> Vec<ActionResult> {
    let time_ms = DAY + ms;
    let planned = |(at, (signer, step)): (usize, (Address, Step))| Planned {
        context: ActionContext {
            chain: selector(chain),
            nonce: time_ms + at as u64,
            vault_address: None,
            expires_after: None,
        },
        signer: Ok(signer),
        known_user: true,
        named: None,
        multi_sig: None,
        broadcaster: None,
        step,
    };
    let actions = steps.into_iter().enumerate().map(planned).collect();
    let results = Plan { chain, time_ms, sub_ms_ns: ns, bundles: Vec::new(), actions }.run(ledgers, height).unwrap();
    *ledgers = Ledgers::decode(chain, &ledgers.encode()).unwrap();
    results
}

#[test]
fn a_block_sets_the_end_that_the_target_sets() {
    let mut seen = [0; 2];
    for f in rows("renew") {
        let mut prices = crate::global_prices::PriceLedger::default();
        prices.last_hlp_cancel = Some(words(f[2]));
        prices.renew_post_only(number(f[0]) as u8, time(f[1]), number(f[3]));
        let end = prices.post_only_until.map(|([a, b, c], height)| format!("{a}/{b}/{c} {height}"));
        assert_eq!(end.as_deref().unwrap_or("-"), f[4], "{f:?}");
        seen[usize::from(end.is_some())] += 1;
    }
    assert_eq!(seen, [37, 28]);
}

/// Both lists of HLP addresses and their neighbours, with any order IDs. The list may be too long.
#[test]
fn a_cancel_keeps_the_time_that_the_target_keeps() {
    let mut seen = [0; 2];
    let before = [0xfd0026, 1, 2];
    for f in rows("cancel") {
        let user = crate::engine::parse_hex_20(f[0]).unwrap();
        let mut ledgers = market("A", 100_000_000);
        ledgers.perps.balances.insert(user, 0);
        ledgers.perps.prices.last_hlp_cancel = Some(before);
        let ids: Vec<_> = (0..number(f[1])).map(|id| (0, OrderId::Numeric(1_000 + id))).collect();
        // The other kind of ID calls the second function.
        let named = ids.iter().map(|_| (0, OrderId::Client([7; 16]))).collect();
        for step in [Step::Cancel(ids), Step::Cancel(named)] {
            let mut ledgers = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
            let results = block(&mut ledgers, ChainName::Testnet, (20_000, 500, 1), vec![(user, step)]);
            let is_rejected = f[2].ends_with("0x158");
            assert_eq!(matches!(results[0], ActionResult::Rejected(0x158)), is_rejected, "{f:?}");
            let kept = ledgers.perps.prices.last_hlp_cancel.unwrap();
            let is_now = f[2].starts_with("now");
            assert_eq!(kept, if is_now { [0xfd0026, 20, 500] } else { before }, "{f:?}");
            seen[usize::from(is_now)] += 1;
        }
    }
    assert_eq!(seen, [70, 36]);
}

fn order(price: u64, tif: TimeInForce) -> Order {
    Order {
        asset: 0,
        is_buy: true,
        price: Quantity::from_atoms(price).unwrap(),
        size: Quantity::from_atoms(1_000_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(tif),
        cloid: None,
    }
}

fn place(tif: TimeInForce) -> Step {
    Step::Order(perp_ledger::batch(&[order(490_000_000, tif)], Grouping::Na, false).unwrap())
}

fn withdraw(time: u64) -> Step {
    let request = withdraw3::Request { destination: format!("0x{}", "02".repeat(20)), amount: "5".into(), time };
    Step::Withdraw3 { fee: 0, request }
}

/// The market of one user with an open order, and a bridge that can pay.
fn world() -> Ledgers {
    let mut ledgers = market("AB", 100_000_000_000);
    ledgers.bridge.bal = 100_000_000_000;
    let first = block(&mut ledgers, ChainName::Testnet, (10_000, 0, 1), vec![(user("A"), place(TimeInForce::Gtc))]);
    assert!(matches!(&first[0], ActionResult::Placed(rows) if rows[0].is_ok()), "{first:?}");
    ledgers
}

/// The tag of each step.
fn tags(results: &[ActionResult]) -> Vec<Option<u16>> {
    let tag = |result: &ActionResult| match result {
        ActionResult::Placed(rows) => rows[0].err().map(|error| error.status().unwrap()),
        ActionResult::Applied => None,
        ActionResult::Rejected(tag) => Some(*tag),
        other => panic!("{other:?}"),
    };
    results.iter().map(tag).collect()
}

fn attempts(id: u64, time: u64) -> Vec<(Address, Step)> {
    let modify = |tif, is_batch| {
        let row = Modification { oid: OrderId::Numeric(id), order: order(480_000_000, tif) };
        Step::Modify(modify::Request::new(&[row], false, is_batch).unwrap())
    };
    let steps = [
        place(TimeInForce::Gtc),
        place(TimeInForce::Ioc),
        place(TimeInForce::Alo),
        modify(TimeInForce::Gtc, false),
        modify(TimeInForce::Gtc, true),
        withdraw(time),
    ];
    steps.into_iter().map(|step| (user("A"), step)).collect()
}

#[test]
fn orders_and_withdrawals_wait_as_the_target_does() {
    let world = world().encode();
    let mut seen = [0; 3];
    for f in rows("code") {
        let mut ledgers = Ledgers::decode(ChainName::Testnet, &world).unwrap();
        ledgers.perps.prices.post_only_until = Some((words(f[1]), number(f[3])));
        ledgers.hardfork.height = number(f[4]);
        assert_eq!(words(f[0]), [0xfd0026, 100, 500]);
        let results = block(&mut ledgers, ChainName::Testnet, (100_000, 500, number(f[2])), attempts(100, 1));
        let code = number(f[5]);
        let expected = if code == 2 {
            // An immediate order finds nothing to trade with, and the first modification has replaced order 100.
            [None, tags(&results)[1], None, None, tags(&results)[4], None]
        } else {
            [Some(0x78), Some(0x78), None, Some(0x78), Some(0x78), Some(0x79)]
        };
        assert_eq!(tags(&results), expected, "{f:?}");
        assert_eq!(tags(&results).iter().flatten().any(|tag| [0x78, 0x79].contains(tag)), code != 2, "{f:?}");
        seen[code as usize] += 1;
    }
    assert_eq!(seen, [75, 60, 105]);
}

/// The age of an update and the period come from the time of the block, also if the clock is ahead of it.
#[test]
fn an_update_is_as_old_as_the_time_of_the_block_says() {
    let mut seen = [0; 2];
    for f in rows("repeat") {
        let mut prices = crate::global_prices::PriceLedger::default();
        prices.stale_after = Some(10.0);
        prices.refresh_guard = BucketGuard { bucket_millis: 1_000, last_bucket: number(f[3]) };
        prices.set_updated(words(f[2]));
        let opening = prices.opening(time(f[1]), 9, 0);
        let is_due = prices.refresh_is_due(time(f[1]), time(f[0]), opening);
        let out = format!("{} {}", if is_due { "due" } else { "-" }, prices.refresh_guard.last_bucket);
        assert_eq!(out, f[4], "{f:?}");
        seen[usize::from(is_due)] += 1;
    }
    assert!(seen[0] > 0 && seen[1] > 0);
}

/// A block whose time is before the clock gives its own time to the guard.
#[test]
fn a_block_behind_the_clock_repeats_no_update() {
    let run = |ms: u64| {
        let mut ledgers = world();
        ledgers.begin_block.bucket_millis = 0;
        let prices = &mut ledgers.perps.prices;
        prices.stale_after = Some(10.0);
        prices.refresh_guard = BucketGuard::new(1_000);
        prices.set_updated([0xfd0026, 100, 0]);
        ledgers.replay.time_ms = DAY + 112_000;
        block(&mut ledgers, ChainName::Testnet, (ms, 0, 9), vec![]);
        ledgers.perps.prices.refresh_guard.last_bucket
    };
    assert_eq!(run(109_000), 0);
    assert_eq!(run(110_000), DAY / 1_000 + 110);
}

/// Whole blocks: the first cancel makes the time known, 30 seconds later trading is post-only, and it opens
/// again 120 seconds and 200 blocks after the last block of the pause.
#[test]
fn a_pause_of_hlp_makes_blocks_post_only() {
    for chain in [ChainName::Local, ChainName::Sandbox, ChainName::Testnet, ChainName::Mainnet] {
        let is_paused = matches!(chain, ChainName::Testnet | ChainName::Mainnet);
        let mut ledgers = world();
        let hlp = PROTECTED_VAULT_SET_B[7];
        ledgers.perps.balances.insert(hlp, 0);
        let cancel = || vec![(hlp, Step::Cancel(vec![(0, OrderId::Numeric(5))]))];
        let mut is_open = |ms: u64, height, mut steps: Vec<(Address, Step)>| {
            steps.insert(0, (user("B"), place(TimeInForce::Gtc)));
            let results = block(&mut ledgers, chain, (ms, 0, height), steps);
            tags(&results[..1])[0].is_none()
        };
        // Without such a cancel hl-node does not know the time.
        assert!(is_open(90_000, 2, vec![]));
        assert!(is_open(100_000, 3, cancel()));
        assert!(is_open(130_000, 4, vec![]));
        assert_eq!(is_open(140_000, 5, vec![]), !is_paused);
        // The cancel in this block ends the pause, and the block after it does not move the end.
        assert_eq!(is_open(150_000, 6, cancel()), !is_paused);
        assert_eq!(is_open(160_000, 206, cancel()), !is_paused);
        assert_eq!(is_open(180_000, 207, cancel()), !is_paused);
        assert_eq!(is_open(200_000, 208, cancel()), !is_paused);
        assert_eq!(is_open(220_000, 209, cancel()), !is_paused);
        assert_eq!(is_open(240_000, 210, cancel()), !is_paused);
        assert_eq!(is_open(260_000, 211, cancel()), !is_paused);
        assert!(is_open(270_000, 212, vec![]));
        let end = ledgers.perps.prices.post_only_until;
        assert_eq!(end, is_paused.then_some(([0xfd0026, 270, 0], 206)));
    }
}
