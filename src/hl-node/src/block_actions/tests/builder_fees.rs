// SPDX-License-Identifier: MIT
//! RE-010 #3919. Blocks of `hl-node` with orders that carry a builder fee, compared with the whole
//! calls of the target in RE-010-i3919-builder-fees-in-blocks.
use super::begin_block_active::{market, number};
use super::*;
use action_wire::user::orders::{Builder, BuilderShare};
use exchange::action_dispatch::{set_referrer, sub_accounts};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use node115_fees::selection::StakeRow;
use node115_orderbook::slab::OrderBuilder;

const VECTORS: &str =
    include_str!("../../../../../research/work-items/RE-010-i3919-builder-fees-in-blocks/vectors.tsv");
const NOW: u64 = 1_704_067_225_000;

const USERS: &str = "ABCDEFKLMNOZ";

fn user(name: &str) -> Address {
    let bytes = [0x91, 0x23, 0x57, 0x42, 0x05, 0xe7, 0x60, 0x61, 0x62, 0x63, 0x64, 0xfe];
    [bytes[USERS.find(name).unwrap()]; 20]
}

fn name(who: &Address) -> char {
    USERS.chars().find(|c| user(&c.to_string()) == *who).unwrap()
}

fn builder(text: &str) -> Option<Builder> {
    let mut f = text.split(':');
    let who = f.next().filter(|who| *who != "-")?;
    let fee = number(f.next().unwrap());
    let share = |text: &str| {
        let (who, share) = text.split_once('=').unwrap();
        BuilderShare { builder: user(who), share: number(share) }
    };
    Some(Builder { builder: user(who), fee, shares: f.next().map_or(vec![], |rows| rows.split(',').map(share).collect()) })
}

fn row(text: &str) -> Order {
    let f: Vec<_> = text.split(',').collect();
    Order {
        asset: 0,
        is_buy: f[0] == "0",
        price: Quantity::from_atoms(number(f[1]) * 10_000).unwrap(),
        size: Quantity::from_atoms(number(f[2]) * 1_000_000).unwrap(),
        reduce_only: f.get(4) == Some(&"r"),
        order_type: OrderType::Limit(match f[3] {
            "0" => TimeInForce::Alo,
            "1" => TimeInForce::Ioc,
            _ => TimeInForce::Gtc,
        }),
        cloid: None,
    }
}

fn block(chain: ChainName, ledgers: &mut Ledgers, time_ms: u64, signer: Address, step: Step) -> Result<ActionResult, String> {
    let context = ActionContext { chain: ChainSelector::Mainnet, nonce: time_ms, vault_address: None, expires_after: None };
    let planned = Planned {
        context,
        signer: Ok(signer),
        known_user: matches!(step, Step::ClaimRewards),
        named: None,
        multi_sig: None,
        broadcaster: None,
        step,
    };
    let plan = Plan { chain, time_ms, sub_ms_ns: 0, bundles: Vec::new(), actions: vec![planned] };
    Ok(plan.run(ledgers, 1)?.remove(0))
}

/// The reply of one operation, without what a block does not tell: whether an accepted order rests.
fn reply(chain: ChainName, ledgers: &mut Ledgers, time: u64, op: &str) -> String {
    let f: Vec<_> = op.split(' ').collect();
    let float = |text: &str| text.parse::<f64>().unwrap();
    let step = match f[0] {
        "approve" => Step::ApproveBuilder { builder: user(f[2]), fee: Ok(number(f[3])) },
        "order" => {
            let orders: Vec<_> = f[3..].iter().map(|text| row(text)).collect();
            Step::Order(perp_ledger::batch(&orders, Grouping::Na, builder(f[2])).unwrap())
        }
        "modify" => {
            let row = Modification { oid: OrderId::Numeric(number(f[2])), order: row(f[4]) };
            Step::Modify(modify::Request::new(&[row], f[3] == "1", true).unwrap())
        }
        "leverage" => Step::Leverage(leverage::Request { asset: 0, is_cross: f[2] == "1", leverage: number(f[3]) as u32 }),
        "cancel" => Step::Cancel(vec![(0, OrderId::Numeric(number(f[2])))]),
        _ => {
            let trading = ledgers.perps.trading.as_mut().unwrap();
            match f[0] {
                "cash" => _ = ledgers.perps.balances.insert(user(f[1]), f[2].parse().unwrap()),
                "spot" => _ = ledgers.spot.user_states.entry(user(f[1])).or_default(),
                "sub" => {
                    let mut bytes = vec![];
                    crate::ledgers::put(&mut bytes, vec![(user(f[2]), vec![(user(f[1]), ("sub".to_owned(), 1u64))])]);
                    ledgers.sub_accounts = SubAccounts::decode(&mut &bytes[..]).unwrap();
                }
                "terms" => {
                    let tier = |text: &str| {
                        let (level, discount) = text.split_once('=').unwrap();
                        StakeRow { bps_of_max_supply_staked: float(level), discount: float(discount) }
                    };
                    let mut tiers = FeeTiers::new([0.0; 2], vec![], vec![], f[3].split(',').map(tier).collect());
                    tiers.referral_discount = float(f[1]);
                    trading.fee_tiers = Some(tiers);
                    ledgers.referral_links.terms.referrer_keep = float(f[2]);
                }
                "fees" => {
                    let tiers = trading.fee_tiers.get_or_insert_default();
                    let mut settings = tiers.settings();
                    let rates = [float(f[2]), float(f[3]), 0.0, 0.0, float(f[4])];
                    settings.insert(user(f[1]), sub_accounts::AccountSettings { rates, extra: None, factor: float(f[5]) });
                    tiers.set_settings(settings);
                }
                "refer" => {
                    let row = set_referrer::User { referrer: Some(user(f[2])) };
                    ledgers.referral_links.users.insert(user(f[1]), row);
                }
                _ => panic!("{op}"),
            }
            return "ok".into();
        }
    };
    match (f[0], block(chain, ledgers, time, user(f[1]), step).unwrap_or_else(|error| panic!("{op}: {error}"))) {
        ("approve", ActionResult::Applied) => "approve 0x1a2".into(),
        ("leverage", ActionResult::Applied) => "leverage 0x1a2".into(),
        ("leverage", ActionResult::Rejected(tag)) => format!("leverage {tag:#x}"),
        ("order", ActionResult::Rejected(tag)) => format!("error {tag:#x}"),
        ("order", ActionResult::Placed(rows)) => {
            let row = |row: &Result<u64, OrderError>| match row {
                Ok(oid) => format!("placed {oid}"),
                Err(OrderError::Market { reason, .. }) => format!("error 0xc8/{}", reason ^ 1 << 63),
                Err(OrderError::PerpMinimum { .. }) => "error 0xc8/1".into(),
                Err(OrderError::PostOnlyCross { .. }) => "error 0xc8/6".into(),
                Err(error) => format!("error {:#x}", error.status().unwrap()),
            };
            rows.iter().map(row).collect::<Vec<_>>().join("; ")
        }
        ("modify", ActionResult::Placed(rows)) => {
            format!("modify {:#x}", rows[0].as_ref().map_or_else(|error| error.status().unwrap(), |_| 0x1a2))
        }
        ("cancel", ActionResult::Cancelled(rows)) => format!("cancel {}", if rows[0].is_ok() { 2 } else { 0 }),
        (_, other) => panic!("{op}: {other:?}"),
    }
}

fn state(ledgers: &Ledgers) -> Vec<String> {
    let perps = &ledgers.perps;
    let trading = perps.trading.as_ref().unwrap();
    let counts = (perps.counters.successes, perps.counters.attempts);
    let mut out = vec![
        format!("next {} count {}/{}", perps.next_order_id, counts.0, counts.1),
        format!("tracker {} {}", trading.aggregate_for_test(), trading.fee_value()),
    ];
    let orders = ledgers.books.get(&0).map_or(vec![], |book| book.open_orders());
    for o in &orders {
        let builder = o.builder.as_ref().map_or("-".into(), |b: &OrderBuilder| {
            let shares: Vec<_> = b.shares.iter().map(|(who, share)| format!("{}={share}", name(who))).collect();
            let shares = if shares.is_empty() { String::new() } else { format!(":{}", shares.join(",")) };
            format!("{}:{}{shares}", name(&b.recipient), b.fee)
        });
        let side = o.side.as_u8();
        out.push(format!("rest {} {} {side} {} {} {builder}", o.oid, name(&o.user), o.limit_px.0, o.sz.0));
    }
    for (who, balance) in &perps.balances {
        let size = trading.position(who, 0).map_or(0, |held| held.size);
        out.push(format!("user {} {balance} {size} {}", name(who), perps.reserved_margin(who)));
        if let Some(held) = trading.position(who, 0).filter(|_| perps.leverage(who, 0).is_some_and(|c| !c.is_cross)) {
            out.push(format!("isolated {} {}", name(who), held.isolated_balance));
        }
        if trading.volume(who) != 0 {
            out.push(format!("volume {} {}", name(who), trading.volume(who)));
        }
    }
    for (who, fees) in &ledgers.builder_approvals {
        let fees: Vec<_> = fees.iter().map(|(who, fee)| format!("{}={fee}", name(who))).collect();
        out.push(format!("approvals {} {}", name(who), fees.join(",")));
    }
    let volume = |key: &(Address, u64)| {
        ledgers.referrals.volume_rows.get(&key.0).and_then(|rows| rows.get(&key.1)).copied().unwrap_or(0)
    };
    let traded = ledgers.referrals.volume_rows.iter().flat_map(|(who, rows)| rows.keys().map(|token| (*who, *token)));
    let keys: BTreeSet<_> = traded.chain(ledgers.referral_links.fees.keys().copied()).collect();
    for key in &keys {
        let cell = ledgers.referral_links.fees.get(key).copied().unwrap_or_default();
        let claimed = ledgers.claims.claimed.get(key).copied().unwrap_or(0);
        let words = [volume(key), cell.credit, claimed, cell.primary_paid, cell.net_fee, cell.protocol_fee];
        out.push(format!("cell {} {} {}", name(&key.0), key.1, words.map(|word| word.to_string()).join(" ")));
    }
    for (who, amount) in &ledgers.collected_builder_fees {
        out.push(format!("collected {} 0 {amount}", name(who)));
    }
    out.retain(|line| !is_empty_row(line));
    out.sort();
    out
}

/// The target keeps a row of fees that is all zero, the ledger does not.
fn is_empty_row(line: &str) -> bool {
    line.starts_with("approvals") && (line.ends_with('-') || line.ends_with(' '))
        || line.starts_with("cell") && line.ends_with(" 0 0 0 0 0 0")
}

fn differences(text: &str) -> (usize, Vec<String>) {
    let (mut compared, mut failed) = (0, vec![]);
    for scenario in text.split("scenario ").skip(1) {
        let mut ops = scenario.split("\n> ");
        let head: Vec<_> = ops.next().unwrap().split(' ').collect();
        let chain = if head[3].trim() == "0" { ChainName::Local } else { ChainName::Mainnet };
        let mut ledgers = market("A", 0);
        ledgers.replay.time_ms = NOW - 1;
        ledgers.perps.balances = head[1].chars().map(|c| (user(&c.to_string()), head[2].parse().unwrap())).collect();
        for (index, block) in ops.enumerate() {
            let lines: Vec<_> = block.lines().collect();
            let ours = reply(chain, &mut ledgers, NOW + index as u64, lines[0]);
            // Each block starts from the stored state.
            ledgers = Ledgers::decode(chain, &ledgers.encode()).unwrap();
            let theirs = lines[1].replace("resting", "placed").replace("filled", "placed");
            // Both words of the volume are the same in this market. The ledger tells one.
            let line = |line: &&str| match line.strip_prefix("volume ") {
                Some(_) => line.rsplit_once(' ').unwrap().0.to_owned(),
                None => line.to_string(),
            };
            let mut target: Vec<_> = lines[2..].iter().map(line).filter(|line| !is_empty_row(line)).collect();
            target.sort();
            let state = state(&ledgers);
            compared += 1;
            if ours != theirs || state != target {
                let only = |a: &[String], b: &[String]| a.iter().filter(|v| !b.contains(v)).cloned().collect::<Vec<_>>();
                failed.push(format!(
                    "{} {index}: {}\n  ours {ours} {:?}\n  target {theirs} {:?}",
                    head[0], lines[0], only(&state, &target), only(&target, &state)
                ));
                break;
            }
        }
    }
    (compared, failed)
}

#[test]
fn builder_fees_are_charged_and_paid_as_in_the_target() {
    let (compared, failed) = differences(VECTORS);
    assert!(failed.is_empty(), "{} of {compared}\n{}", failed.len(), failed.join("\n"));
    assert_eq!(compared, VECTORS.lines().filter(|line| line.starts_with("> ")).count());
}

/// Each edit of the vectors changes the result of one operation or more.
#[test]
fn an_edited_vector_is_detected() {
    for (scenario, from, to) in [
        ("rest-and-trade", "collected K 0 ", "collected K 0 1"),
        ("rest-and-trade", "A 0 50000 600 K:50", "A 0 50000 600 K:49"),
        ("shares", "K:100:B=30000,C=20000", "K:100:B=30000,C=20001"),
        ("sub-account", "> sub E A", "> sub E B"),
        ("approval", "error 0x13a", "error 0x139"),
        ("close-with-68875", "> cash A -47431125", "> cash A -47431126"),
        ("modify", "rest 101 A 0 49800 500 K:45", "rest 101 A 0 49800 500 -"),
        ("isolated-taker", "> leverage A 0 5", "> leverage A 1 5"),
        ("builder-stake-local", "fees L 0.00045 0.00015 1 1", "fees L 0.00045 0.00015 10 1"),
    ] {
        let start = VECTORS.find(&format!("scenario {scenario} ")).unwrap();
        let end = VECTORS[start + 1..].find("scenario ").unwrap() + start + 1;
        let text = &VECTORS[start..end];
        assert_eq!(differences(text).1, Vec::<String>::new());
        assert!(text.contains(from), "{scenario}: {from}");
        assert!(!differences(&text.replacen(from, to, 1)).1.is_empty(), "{scenario}: {from}");
    }
}

fn traded() -> Ledgers {
    let mut ledgers = market("A", 0);
    ledgers.replay.time_ms = NOW - 1;
    ledgers.perps.balances = ["A", "B", "K"].map(|who| (user(who), 1_000_000_000)).into();
    ledgers.spot.tokens.push(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
    for (at, op, expected) in [
        (0, "approve A K 100", "approve 0x1a2"),
        (1, "order A K:100 0,50000,20000,2", "placed 100"),
        (2, "order B - 1,50000,20000,2", "placed 101"),
    ] {
        assert_eq!(reply(ChainName::Mainnet, &mut ledgers, NOW + at, op), expected);
    }
    ledgers
}

/// The fee of 0.1% of 1,000 USD waits for the builder, who gets it in the spot account.
#[test]
fn a_builder_claims_the_fees_of_its_orders() {
    let mut ledgers = traded();
    let key = (user("K"), 0);
    assert_eq!(ledgers.referral_links.fees[&key].credit, 100_000_000);
    assert_eq!(ledgers.perps.balances[&key.0], 1_000_000_000);
    let claim = |ledgers: &mut Ledgers, at| block(ChainName::Mainnet, ledgers, NOW + at, user("K"), Step::ClaimRewards);
    assert_eq!(claim(&mut ledgers, 3), Ok(ActionResult::Applied));
    assert_eq!(ledgers.spot.user_balance(&key.0, 0).total, 100_000_000);
    // What it got in all stays.
    assert_eq!(ledgers.collected_builder_fees, [(key.0, 100_000_000)].into());
    assert!(!ledgers.referral_links.fees.contains_key(&key));
    assert!(matches!(claim(&mut ledgers, 4), Ok(ActionResult::Rejected(_))));
}

#[test]
fn a_builder_fee_of_a_vault_refuses_the_block() {
    let order = |fee| Step::Order(perp_ledger::batch(&[row("0,50000,300,2")], Grouping::Na, builder(fee)).unwrap());
    let mut ledgers = traded();
    ledgers.vaults = crate::user_vaults::Vaults::sample();
    let vault = [155; 20];
    ledgers.perps.balances.insert(vault, 1_000_000_000);
    let refused = block(ChainName::Mainnet, &mut ledgers, NOW + 3, vault, order("K:0"));
    assert_eq!(refused.unwrap_err(), "action 0: a builder fee on an order of a vault is not implemented");
}

#[test]
fn shares_of_a_builder_fee_with_another_dex_refuse_the_block() {
    let order = |fee| Step::Order(perp_ledger::batch(&[row("0,50000,300,2")], Grouping::Na, builder(fee)).unwrap());
    let mut ledgers = traded();
    ledgers.deployment = Some(crate::engine::deployment_tests::l1_votes::ledgers_with_a_dex("builder-shares").deployment.unwrap());
    let mut run = |at, fee| block(ChainName::Mainnet, &mut ledgers, NOW + at, user("A"), order(fee));
    let refused = run(3, "K:5:B=100").unwrap_err();
    assert_eq!(refused, "action 0: shares of a builder fee with a HIP-3 DEX are not implemented");
    assert!(matches!(run(4, "K:5"), Ok(ActionResult::Placed(_))));
}

/// #115 0x55f43a0 through 0x3beb980 and the approval writer. Exercise the
/// actual block path and the stored approval after a ledger round trip.
#[test]
fn approvals_include_the_builders_positions() {
    use crate::trades::Held;
    let cases = include_str!("../../../../../research/work-items/RE-010-i11358-builder-value/cases.tsv");
    let (signer, builder) = ([0x45; 20], [0x21; 20]);
    let mut counts = [0; 3];
    for line in cases.lines().skip(1) {
        let columns: [&str; 6] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let [cash, fee, positions, value, tag, stored] = columns;
        let (cash, fee) = (cash.parse::<i64>().unwrap(), number(fee));
        let mut ledgers = market("A", 0);
        ledgers.replay.time_ms = NOW - 1;
        let perps = &mut ledgers.perps;
        perps.balances = [(builder, cash), (signer, 0)].into();
        let template = perps.markets[0].clone();
        for (asset, data) in positions.split(';').filter(|_| positions != "-").enumerate() {
            let [mode, leverage, isolated_balance, size, mark, oracle]: [i64; 6] =
                data.split(',').map(|x| x.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
            let mut row = template.clone();
            row.name = format!("M{asset}");
            row.mark_px = mark.try_into().unwrap();
            row.oracle_px = oracle.try_into().unwrap();
            if asset == 0 { perps.markets[0] = row; } else { perps.markets.push(row); }
            let choice = leverage::Choice { is_cross: mode == 0, leverage: leverage.try_into().unwrap(), margin_table: 50 };
            perps.leverages.insert((builder, asset as u64), choice);
            let held = Held { size, isolated_balance, ..Default::default() };
            perps.trading.as_mut().unwrap().hold(builder, asset as u32, held);
        }
        let request = Step::ApproveBuilder { builder, fee: Ok(fee) };
        let got = block(ChainName::Mainnet, &mut ledgers, NOW, signer, request);
        let want = match (fee, tag) {
            (0, "0x1a2") => { counts[0] += 1; ActionResult::Applied }
            (_, "0x138") => { counts[1] += 1; ActionResult::Rejected(0x138) }
            (_, "0x1a2") => { counts[2] += 1; ActionResult::Applied }
            _ => panic!("{line}"),
        };
        assert_eq!(got, Ok(want), "{line}");
        if fee != 0 {
            assert_eq!(value.parse::<i64>().unwrap() >= MIN_BUILDER_BALANCE, tag == "0x1a2");
        }
        let back = Ledgers::decode(ChainName::Mainnet, &ledgers.encode()).unwrap();
        assert_eq!(back.builder_approvals.contains_key(&signer), tag == "0x1a2", "{line}");
        let approval = back.builder_approvals.get(&signer).and_then(|rows| rows.get(&builder));
        assert_eq!(approval.copied(), (stored != "0").then(|| number(stored)), "{line}");
        assert_eq!(back.perps.balances[&builder], cash, "{line}");
        if fee != 0 {
            let actual = back.perps.clone().with_exchange(&mut Default::default(), |venue, perps, _| {
                builder_value(venue, perps, builder)
            });
            assert_eq!(actual, Ok(value.parse().unwrap()), "{line}");
        }
    }
    assert_eq!(counts, [9, 10, 19]);
}

#[test]
fn a_zero_mark_and_an_out_of_range_mark_have_different_results() {
    use crate::trades::Held;
    let (signer, builder) = ([0x45; 20], [0x21; 20]);
    for (mark, size) in [(0, 1), (1 << 63, 1), (i64::MAX as u64, 2)] {
        let mut ledgers = market("A", 0);
        ledgers.replay.time_ms = NOW - 1;
        let perps = &mut ledgers.perps;
        perps.balances = [(builder, MIN_BUILDER_BALANCE), (signer, 0)].into();
        perps.markets[0].mark_px = mark;
        let choice = leverage::Choice { is_cross: true, leverage: 3, margin_table: 50 };
        perps.leverages.insert((builder, 0), choice);
        perps.trading.as_mut().unwrap().hold(builder, 0, Held { size, ..Default::default() });
        let request = Step::ApproveBuilder { builder, fee: Ok(7) };
        let got = block(ChainName::Mainnet, &mut ledgers, NOW, signer, request);
        if mark == 0 {
            assert_eq!(got, Ok(ActionResult::Applied));
        } else {
            assert!(got.unwrap_err().contains("builder position"));
            assert!(!ledgers.builder_approvals.contains_key(&signer));
        }
    }
}
