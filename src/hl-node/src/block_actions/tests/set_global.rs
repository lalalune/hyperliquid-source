// SPDX-License-Identifier: MIT
//! RE-010 #3919. Blocks with `setGlobal` against whole runs of 0x54358a0 and
//! 0x54df490 in RE-010-i3919-set-global.
use super::*;
use super::begin_block_active::{market, number, state, target, user};
use crate::global_prices::PriceLedger;
use crate::l1_validators::{Profile, ValidatorStore};
use action_wire::user::nested::{GlobalPxs, NestedAction, PricePair, ScalarUpdates};
use exchange::clock::ExchangeTime;
use node115_staking::snapshot_publication::{Member, Moment, Snapshot};

const VECTORS: &str = include_str!("../../../../exchange/tests/data/set_global_115.tsv");
const DAY: u64 = 1_704_067_200_000;
const PLACED: u64 = DAY + 15_000;

fn time(second: u32) -> [u32; 3] {
    [0xfd0016, second, 0]
}

/// The step that a block makes of the action of a `> global` line.
fn step(f: &[&str]) -> Step {
    let text = |token: &str| match token.split_once('*') {
        _ if token == "-" => None,
        _ if token == "''" => Some(String::new()),
        Some((unit, count)) => Some(unit.repeat(count.parse().unwrap())),
        None => Some(token.to_owned()),
    };
    let pairs = |rows: &str, none: &str, between: char| -> Vec<[Option<String>; 2]> {
        let rows = rows.split(';').filter(|_| rows != none);
        rows.map(|row| row.split_once(between).map(|(a, b)| [text(a), text(b)]).unwrap()).collect()
    };
    let (pxs, external) = (pairs(f[0], "none", '/'), pairs(f[1], "-", '='));
    let (usdt, native) = (text(f[2]), text(f[3]));
    let action = NestedAction::SetGlobal {
        pxs: pxs.iter().map(|[a, b]| GlobalPxs(a.as_deref(), b.as_deref())).collect(),
        external_perp_pxs: external.iter().map(|[a, b]| PricePair(a.as_deref().unwrap(), b.as_deref().unwrap())).collect(),
        scalar_updates: ScalarUpdates { usdt_usdc_px: usdt.as_deref(), native_px: native.as_deref() },
    };
    let bytes = action.encode(ContainerMode::Map).unwrap();
    Step::SetGlobal(global_prices::Request::decode(&bytes).unwrap())
}

/// `A` signs for the validator of epoch 7.
fn world(epoch: u64) -> Ledgers {
    let mut ledgers = market("ABCDEF", 100_000_000);
    let other = Profile { cold: [1; 20], stakes: [([0xd0; 20], 1)].into() };
    let members: BTreeMap<_, _> = [([1; 32], Member { signer: user("A"), other })].into();
    let moment = Moment { packed_date: 0, seconds: 0, nanos: 0 };
    ledgers.l1_validators.store = Some(ValidatorStore {
        history: [(7, Snapshot { members: members.clone(), moment })].into(),
        active: members,
        moment,
        period: 86_400.try_into().unwrap(),
        selected_epoch: epoch,
        next_epoch: epoch + 1,
    });
    let prices = &mut ledgers.perps.prices;
    // The market of the runs has a third price of an earlier year.
    prices.hold(0, [16_138_266, 20, 0], time(5));
    prices.stale_after = Some(10.0);
    prices.refresh_guard = BucketGuard::new(1_000);
    prices.refresh_guard.last_bucket = u64::MAX;
    ledgers
}

fn stored(ledgers: &Ledgers) -> Ledgers {
    Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap()
}

/// The lines of a price update that both sides have, in order of the text.
fn compared(lines: &[&str]) -> Vec<String> {
    let kinds = ["px", "premium", "average", "update", "updated", "scalars", "warning"];
    let own = lines.iter().filter(|line| kinds.contains(&line.split(' ').next().unwrap()));
    let mut out: Vec<_> = own.map(|line| line.to_string()).collect();
    out.extend(target(lines).into_iter().filter(|l| !l.starts_with("recent") && !l.starts_with("samples")));
    out.sort();
    out
}

fn ours(ledgers: &Ledgers, warnings: &[String]) -> Vec<String> {
    let mut out: Vec<_> = warnings.iter().map(|text| format!("warning {text}")).collect();
    out.extend(ledgers.perps.prices.lines(&ledgers.perps.markets[0]));
    out.extend(state(ledgers, "ABCDEF", 100_000_000));
    out.retain(|l| !l.starts_with("recent") && !l.starts_with("samples"));
    out.sort();
    out
}

/// The number of price updates and actions of a run that blocks repeat, and what differs. `None`
/// for a run with what blocks do not take: trigger orders, and a halted market.
fn run(lines: &[&str]) -> Option<(usize, Vec<String>)> {
    let refused = ["> modify", "> trail", "> halted"];
    if lines.iter().any(|line| refused.iter().any(|kind| line.starts_with(kind))) {
        return None;
    }
    let mut ledgers = world(if lines.contains(&"> epoch 8") { 8 } else { 7 });
    let places = lines.iter().filter(|line| line.starts_with("> place")).enumerate().map(|(i, line)| {
        let f: Vec<_> = line.split(' ').collect();
        (user(f[2]), PLACED + i as u64, order(f[3] == "0", number(f[4]), number(f[5])))
    });
    let places: Vec<_> = places.collect();
    at(&mut ledgers, PLACED, places);

    let (mut done, mut failed) = (0, vec![]);
    let starts: Vec<_> = (0..lines.len()).filter(|&i| lines[i].starts_with("> global") || lines[i].starts_with("> refresh")).collect();
    for (n, &start) in starts.iter().enumerate() {
        let block = &lines[start + 1..starts.get(n + 1).copied().unwrap_or(lines.len())];
        let f: Vec<_> = lines[start].split(' ').collect();
        let time_ms = DAY + 1_000 * number(f[2]);
        ledgers = stored(&ledgers);
        let (reply, warnings) = if f[1] == "refresh" {
            ledgers.begin_block.last_bucket = 0;
            ledgers.perps.prices.refresh_guard.last_bucket = 0;
            assert_eq!(at(&mut ledgers, time_ms, vec![]), []);
            assert_ne!(ledgers.perps.prices.refresh_guard.last_bucket, 0);
            ledgers.perps.prices.refresh_guard.last_bucket = u64::MAX;
            ("reply refresh ok".to_string(), vec![])
        } else {
            let row = (user(f[3]), time_ms + n as u64, step(&f[4..]));
            match at(&mut ledgers, time_ms, vec![row]).remove(0) {
                ActionResult::PricesSet(warnings) => ("reply global ok".to_string(), warnings),
                ActionResult::Rejected(tag) => (format!("reply global {tag:#x}"), vec![]),
                other => panic!("{other:?}"),
            }
        };
        // Blocks drop the warnings of a repeated update.
        let mut theirs = compared(block);
        theirs.retain(|line| f[1] != "refresh" || !line.starts_with("warning"));
        done += 1;
        theirs.push(block[0].to_string());
        let mut own = ours(&ledgers, &warnings);
        own.push(reply);
        if theirs != own {
            let only = |a: &[String], b: &[String]| a.iter().filter(|l| !b.contains(l)).cloned().collect::<Vec<_>>();
            failed.push(format!("{}: target {:?}, here {:?}", lines[start], only(&theirs, &own), only(&own, &theirs)));
        }
    }
    Some((done, failed))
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

fn scenario(name: &str) -> Vec<&'static str> {
    scenarios().into_iter().find(|lines| lines[0].split(' ').nth(1) == Some(name)).unwrap()
}

/// Prices, averages, warnings, orders and accounts are those of the target, also after the state
/// was stored between two blocks.
#[test]
fn blocks_set_prices_as_the_target_does() {
    let (mut done, mut failed, mut runs) = (0, vec![], 0);
    for lines in scenarios() {
        if let Some((n, bad)) = run(&lines) {
            (done, runs) = (done + n, runs + 1);
            failed.extend(bad);
        }
    }
    assert!(failed.is_empty(), "{} of {done}\n{}", failed.len(), failed.join("\n"));
    assert_eq!((runs, done), (17, 90));
}

#[test]
fn an_edited_action_gives_other_prices() {
    for (name, from, to) in [
        ("external-price", "ABC=4.7", "ABC=4.8"),
        ("absent-prices", "26 A 5/-", "26 B 5/-"),
        ("scalars", "1.001 20.01", "1.002 20.01"),
        ("rounding", "4.99995/5.00005", "4.99995/5.0001"),
        ("no-epoch", "> epoch 8", "> epoch 7"),
        ("repeated-update-refused-prices", "refresh 40", "refresh 41"),
    ] {
        let mut lines = scenario(name);
        let at = lines.iter().position(|line| line.contains(from)).expect(name);
        let edited = lines[at].replacen(from, to, 1);
        lines[at] = &edited;
        assert!(!run(&lines).unwrap().1.is_empty(), "{name}");
    }
}

/// An update is repeated when it is 10 seconds old, once in each period of the guard. An update that
/// is not old does not use up the period.
#[test]
fn an_old_update_is_repeated_once_in_each_period() {
    let mut ledgers = world(7);
    ledgers.begin_block.bucket_millis = 1_000;
    let row = (user("A"), DAY + 26_000, step(&["5/5", "-", "-", "-"]));
    at(&mut ledgers, DAY + 26_000, vec![row]);
    ledgers.perps.prices.refresh_guard = BucketGuard::new(4_000);
    let mut block = |second: u64| {
        ledgers = stored(&ledgers);
        at(&mut ledgers, DAY + 1_000 * second, vec![]);
        let lines = ledgers.perps.prices.lines(&ledgers.perps.markets[0]);
        let line = lines.into_iter().find(|line| line.starts_with("px 0")).unwrap();
        (line.split('/').nth(1).unwrap().parse::<u64>().unwrap(), ledgers.perps.prices.refresh_guard.last_bucket)
    };
    let bucket = |second| (DAY / 1_000 + second) / 4;
    assert_eq!(block(35), (26, 0));
    assert_eq!(block(36), (36, bucket(36)));
    assert_eq!(block(39), (36, bucket(36)));
    assert_eq!(block(41), (41, bucket(40)));
}

/// The gate `0x54b0cca..0x54b0d4e` before the age of the update: the state and what `gate.py` observed.
#[test]
fn an_old_update_is_not_repeated_while_the_target_is_closed() {
    let rows = include_str!("../../../../exchange/tests/data/refresh_gate_115.tsv").lines().filter(|l| !l.starts_with('#'));
    let mut seen = [0; 2];
    for row in rows {
        let f: Vec<_> = row.split('\t').collect();
        let clock = |text: &str| -> [u32; 3] {
            text.split('/').map(|v| v.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap()
        };
        let mut prices = PriceLedger::default();
        prices.stale_after = Some(10.0);
        prices.refresh_guard = BucketGuard::new(1_000);
        prices.post_only_until = Some((clock(f[1]), number(f[3])));
        let now = ExchangeTime::from_words(clock(f[0])).unwrap();
        let is_due = prices.refresh_is_due(now, now, prices.opening(now, number(f[2]), number(f[4])));
        assert_eq!(is_due, f[5] == "open", "{row}");
        assert_eq!(prices.refresh_guard.last_bucket != 0, is_due, "{row}");
        seen[usize::from(is_due)] += 1;
    }
    assert_eq!(seen, [204, 264]);
}

/// A block asks the gate with its own time and height, and the state keeps the two words.
#[test]
fn blocks_repeat_an_old_update_once_trading_is_open() {
    let mut ledgers = world(7);
    ledgers.begin_block.bucket_millis = 1_000;
    let row = (user("A"), DAY + 26_000, step(&["5/5", "-", "-", "-"]));
    at(&mut ledgers, DAY + 26_000, vec![row]);
    ledgers.perps.prices.refresh_guard = BucketGuard::new(1_000);
    ledgers.perps.prices.post_only_until = Some((time(50), 9));
    let mut block = |second: u64, height: u64| {
        ledgers = stored(&ledgers);
        let plan = Plan { chain: ChainName::Testnet, time_ms: DAY + 1_000 * second, sub_ms_ns: 0, bundles: Vec::new(), actions: vec![] };
        plan.run(&mut ledgers, height).unwrap();
        ledgers.perps.prices.refresh_guard.last_bucket != 0
    };
    assert!(!block(49, 9));
    assert!(!block(50, 8));
    assert!(block(51, 9));
}

/// What the target does with trigger orders and with accounts below their margin is not done here.
#[test]
fn a_block_that_would_do_more_is_refused() {
    let set = |ledgers: &mut Ledgers, second: u64, by| {
        let row = (user(by), DAY + 1_000 * second, step(&["4.9/4.9", "-", "-", "-"]));
        try_at(ledgers, DAY + 1_000 * second, vec![row])
    };
    let with_orders = || {
        let mut ledgers = world(7);
        let rows = vec![(user("B"), PLACED, order(false, 50_000, 600)), (user("C"), PLACED, order(true, 50_000, 600))];
        at(&mut ledgers, PLACED, rows);
        ledgers
    };
    let mut ledgers = with_orders();
    assert_eq!(set(&mut ledgers, 26, "A"), Ok(vec![ActionResult::PricesSet(vec![])]));
    assert_eq!(ledgers.perps.markets[0].mark_px, 49_500);

    // The long position of C is worth 297 USD, so its margin is 2% of that.
    for (cash, is_refused) in [(593_999, true), (594_000, false)] {
        let mut ledgers = with_orders();
        let loss = 600 * (50_000 - 49_500);
        *ledgers.perps.balances.get_mut(&user("C")).unwrap() = cash + loss - 600 * 50_000;
        let result = set(&mut ledgers, 26, "A");
        assert_eq!(result.is_err_and(|e| e.contains("liquidates")), is_refused, "{cash}");
    }

    // A refused action changes no price, so it is not a reason to refuse the block.
    let mut ledgers = with_orders();
    ledgers.triggers.insert(TriggerOrder {
        oid: 7,
        user: user("B"),
        side: Side::Bid,
        limit_px: Px(56_000),
        sz: Sz(100),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: true, trigger_px: Px(55_000), tpsl: Tpsl::Sl },
        timestamp: PLACED,
        cloid: None,
        peer_oid: None,
    });
    assert_eq!(set(&mut ledgers, 26, "B"), Ok(vec![ActionResult::Rejected(0x98)]));
    assert!(set(&mut ledgers, 27, "A").unwrap_err().contains("trigger orders"));
}
