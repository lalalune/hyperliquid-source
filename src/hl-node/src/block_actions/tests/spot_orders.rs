// SPDX-License-Identifier: MIT
//! RE-010 #3919. Blocks of `hl-node` with limit orders on spot pairs, compared with the whole calls
//! of the target in RE-010-i3919-spot-orders-in-blocks.
use super::begin_block_active::{market, number};
use super::*;
use crate::perp_deploy::{DeployInputs, Deployment};
use crate::spot_deployment::SpotMarketInputs;
use crate::spot_pairs::{PairBook, PairToken, SpotPair, SpotPairs};
use action_wire::user::orders::{Builder, TriggerKind};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use dex_registry::schema::Hip3Limits;
use exchange::action_dispatch::{set_referrer, sub_accounts};
use node115_fees::selection::StakeRow;

const VECTORS: &str = include_str!("../../../../../research/work-items/RE-010-i3919-spot-orders-in-blocks/vectors.tsv");
pub(crate) const NOW: u64 = 1_704_067_225_000;
const USERS: &str = "ABCDEFKLMNOZ";
const PRICES: [u64; 2] = [50_000, 200_000_000];

pub(crate) fn user(name: &str) -> Address {
    let bytes = [0x91, 0x23, 0x57, 0x42, 0x05, 0xe7, 0x60, 0x61, 0x62, 0x63, 0x64, 0xfe];
    [bytes[USERS.find(name).unwrap()]; 20]
}

fn name(who: &Address) -> char {
    USERS.chars().find(|c| user(&c.to_string()) == *who).unwrap()
}

fn row(text: &str) -> Order {
    let (asset, rest) = text.split_once(':').unwrap();
    let f: Vec<_> = rest.split(',').collect();
    Order {
        asset: number(asset) as u32,
        is_buy: f[0] == "0",
        price: Quantity::from_atoms(number(f[1])).unwrap(),
        size: Quantity::from_atoms(number(f[2])).unwrap(),
        reduce_only: f[4..].contains(&"r"),
        order_type: OrderType::Limit(match f[3] {
            "0" => TimeInForce::Alo,
            "1" => TimeInForce::Ioc,
            "2" => TimeInForce::Gtc,
            "3" => TimeInForce::FrontendMarket,
            _ => TimeInForce::LiquidationMarket,
        }),
        cloid: f[4..].iter().find_map(|word| word.strip_prefix('c')).map(|id| u128::from(number(id)).to_be_bytes()),
    }
}

fn deployment() -> Deployment {
    let limits = Hip3Limits {
        total_oi_cap2: 11,
        oi_sz_cap_per_perp: 12,
        max_transfer_ntl2: 13,
        max_under_initial_margin_transfer_ntl2: 14,
        daily_px_range: 15.try_into().unwrap(),
        max_n_users_with_positions: 16,
    };
    let inputs = DeployInputs {
        limits,
        auction: None,
        require_isolated: false,
        class_4_open: false,
        other_classes_open: false,
        classes: Default::default(),
        deployment_classes: Default::default(),
        aqav2_roles: Default::default(),
        active_outcome_deployers: Default::default(),
        names_68: Default::default(),
        names_38: Default::default(),
    };
    let pair = |base| SpotPair { base, quote: 0, registered: set_referrer::Moment::new(1, 0, 0).unwrap() };
    let market = SpotMarketInputs {
        pairs: SpotPairs {
            pairs: vec![pair(1), pair(2)],
            tokens: vec![
                PairToken::default(),
                PairToken { listed: vec![0], ..PairToken::default() },
                PairToken { listed: vec![1], deployer: Some(user("K")), deployer_trading_fee_share: 40_000 },
            ],
            books: vec![PairBook { spot: 0, px: PRICES[0] }, PairBook { spot: 1, px: PRICES[1] }],
            deploy_auction: None,
        },
        ..SpotMarketInputs::default()
    };
    Deployment::new(inputs, Some(market))
}

/// The state of the rig: PURR (2 and 8 decimals) and JEFF (0 and 5) against USDC.
pub(crate) fn opened(users: &str, usdc: u64) -> Ledgers {
    let mut ledgers = market("A", 0);
    ledgers.perps.balances = users.chars().map(|who| (user(&who.to_string()), 0)).collect();
    ledgers.replay.time_ms = NOW - 1;
    ledgers.perps.trading.as_mut().unwrap().fee_tiers = Some(FeeTiers::new([0.0007, 0.0004], vec![], vec![], vec![]));
    ledgers.spot.tokens = [("USDC", 8, 8), ("PURR", 2, 8), ("JEFF", 0, 5)]
        .map(|(name, sz_decimals, wei_decimals)| SpotTokenSpec { name: name.into(), sz_decimals, wei_decimals })
        .into();
    ledgers.spot.token_to_max_supply = [(0, 10u64.pow(18)), (1, 10u64.pow(18)), (2, 10u64.pow(18))].into();
    for who in users.chars() {
        let rows = [(0, usdc), (1, 10u64.pow(14)), (2, 10u64.pow(11))];
        let rows = rows.map(|(token, total)| (token, SpotBalance { total, ..SpotBalance::default() }));
        ledgers.spot.user_states.insert(user(&who.to_string()), rows.into());
    }
    ledgers.quote_tokens = Some(QuoteTokenState { status: [(0, 0)].into(), ..QuoteTokenState::default() });
    ledgers.deployment = Some(deployment());
    ledgers.spot_trades.open_pairs = [0, 1].into();
    ledgers
}

pub(crate) struct Run {
    pub(crate) chain: ChainName,
    pub(crate) height: u64,
    pub(crate) ledgers: Ledgers,
}

impl Run {
    fn block(&mut self, time_ms: u64, signer: Address, step: Step) -> Result<ActionResult, String> {
        let context = ActionContext { chain: ChainSelector::Mainnet, nonce: time_ms, vault_address: None, expires_after: None };
        let planned = Planned {
            context,
            signer: Ok(signer),
            known_user: false,
            named: None,
            multi_sig: None,
            broadcaster: None,
            step,
        };
        let plan = Plan { chain: self.chain, time_ms, sub_ms_ns: 0, bundles: Vec::new(), actions: vec![planned] };
        Ok(plan.run(&mut self.ledgers, self.height)?.remove(0))
    }

    fn market(&mut self) -> &mut SpotMarketInputs {
        self.ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap()
    }

    /// The reply of one operation, without what a block does not tell: whether an accepted order rests.
    pub(crate) fn reply(&mut self, time: u64, op: &str) -> String {
        let f: Vec<_> = op.split(' ').collect();
        let float = |text: &str| text.parse::<f64>().unwrap();
        match f[0] {
            "order" => {
                let orders: Vec<_> = f[2..].iter().map(|text| row(text)).collect();
                let step = Step::Order(perp_ledger::batch(&orders, Grouping::Na, None).unwrap());
                return match self.block(time, user(f[1]), step).unwrap_or_else(|error| panic!("{op}: {error}")) {
                    // A price off the tick rejects the whole action. A block keeps the tag of it only.
                    ActionResult::Rejected(0xc8) => "error 0xc8/0".into(),
                    ActionResult::Rejected(tag) => format!("error {tag:#x}"),
                    ActionResult::Placed(rows) => {
                        let row = |row: &Result<u64, OrderError>| match row {
                            Ok(oid) => format!("placed {oid}"),
                            Err(OrderError::Market { reason, .. }) => format!("error 0xc8/{}", reason ^ 1 << 63),
                            Err(OrderError::SpotMarket { words, .. }) => format!("error 0xc8/{}", words[0] ^ 1 << 63),
                            Err(OrderError::MinimumNotional { .. }) => "error 0xc8/1".into(),
                            Err(OrderError::PostOnlyCross { .. }) => "error 0xc8/6".into(),
                            Err(error) => error.status().map_or_else(|| format!("{error:?}"), |tag| format!("error {tag:#x}")),
                        };
                        rows.iter().map(row).collect::<Vec<_>>().join("; ")
                    }
                    other => panic!("{op}: {other:?}"),
                };
            }
            "cancel" => {
                let step = Step::Cancel(vec![(10_000 + number(f[2]) as u32, OrderId::Numeric(number(f[3])))]);
                return match self.block(time, user(f[1]), step) {
                    Ok(ActionResult::Cancelled(rows)) => format!("cancel {}", if rows[0].is_ok() { "0x1a2" } else { "0xc9" }),
                    other => panic!("{op}: {other:?}"),
                };
            }
            // `hl-node` has no pairs with seeded orders.
            "seed" => return "events 0".into(),
            "fund" => {
                let rows = self.ledgers.spot.user_states.get_mut(&user(f[1])).unwrap();
                rows.get_mut(&(number(f[2]) as usize)).unwrap().total = number(f[3]);
            }
            "freeze" => _ = self.market().frozen.insert(number(f[2]) as usize, [user(f[1])].into()),
            "halt" => self.ledgers.quote_tokens.as_mut().unwrap().status = [(0, number(f[1]) as u8)].into(),
            "off" => self.market().switched_off = f[1] == "1",
            "restrict" => self.ledgers.restricted = [user(f[1])].into(),
            // The rig opens other orders at 5001.
            "height" => {
                self.height = number(f[1]);
                self.ledgers.perps.prices.post_only_until = Some(([0; 3], 5_001));
            }
            "open" => self.ledgers.spot_trades.open_pairs = f[1..].iter().map(|pair| number(pair)).collect(),
            "sub" => {
                let mut bytes = vec![];
                crate::ledgers::put(&mut bytes, vec![(user(f[2]), vec![(user(f[1]), ("sub".to_owned(), 1u64))])]);
                self.ledgers.sub_accounts = SubAccounts::decode(&mut &bytes[..]).unwrap();
            }
            "terms" => {
                let tier = |text: &str| {
                    let (level, discount) = text.split_once('=').unwrap();
                    StakeRow { bps_of_max_supply_staked: float(level), discount: float(discount) }
                };
                let mut tiers = FeeTiers::new([0.0007, 0.0004], vec![], vec![], f[3].split(',').map(tier).collect());
                tiers.referral_discount = float(f[1]);
                self.ledgers.perps.trading.as_mut().unwrap().fee_tiers = Some(tiers);
                self.ledgers.referral_links.terms.referrer_keep = float(f[2]);
            }
            "rates" => {
                let tiers = self.ledgers.perps.trading.as_mut().unwrap().fee_tiers.as_mut().unwrap();
                let mut settings = tiers.settings();
                let rates = [0.00045, 0.00015, float(f[2]), float(f[3]), float(f[4])];
                settings.insert(user(f[1]), sub_accounts::AccountSettings { rates, extra: None, factor: float(f[5]) });
                tiers.set_settings(settings);
            }
            "refer" => {
                let row = set_referrer::User { referrer: Some(user(f[2])) };
                self.ledgers.referral_links.users.insert(user(f[1]), row);
            }
            _ => panic!("{op}"),
        }
        "ok".into()
    }

    fn state(&self) -> Vec<String> {
        let ledgers = &self.ledgers;
        let perps = &ledgers.perps;
        let counts = (perps.counters.successes, perps.counters.attempts);
        let mut out = vec![
            format!("next {} count {}/{}", perps.next_order_id, counts.0, counts.1),
            format!("tracker {}", perps.trading.as_ref().unwrap().aggregate_for_test()),
        ];
        for (pair, price) in PRICES.into_iter().enumerate() {
            let book = ledgers.books.get(&(10_000 + pair as u32));
            let price = book.and_then(|book| book.last_trade_px()).map_or(price, |px| px.0);
            out.push(format!("last {pair} {price}"));
            for o in book.map_or(vec![], |book| book.open_orders()) {
                let tif = match o.tif {
                    Some(Tif::Alo) => 0,
                    Some(Tif::Ioc) => 1,
                    _ => 2,
                };
                let (who, side) = (name(&o.user), o.side.as_u8());
                let cloid = o.cloid.map_or(String::new(), |id| format!(" c{:02x}", u128::from_be_bytes(id)));
                out.push(format!("rest {pair} {} {who} {side} {} {} {} {tif}{cloid}", o.oid, o.limit_px.0, o.sz.0, o.orig_sz.0));
            }
        }
        for (who, count) in perps.open_orders().iter().filter(|(_, count)| **count != 0) {
            out.push(format!("open {} {count}", name(who)));
        }
        for (who, rows) in &ledgers.spot.user_states {
            for (token, b) in rows {
                out.push(format!("balance {} {token} {} {} {}", name(who), b.total, b.hold, b.entry_ntl));
            }
        }
        for (who, (scaled, raw)) in &ledgers.spot_trades.volumes {
            out.push(format!("volume {} {scaled} {raw}", name(who)));
        }
        for ((who, _), (maker, taker)) in &ledgers.spot_trades.days {
            out.push(format!("day {} {maker} {taker}", name(who)));
        }
        for (scaled, raw) in ledgers.spot_trades.totals.values() {
            out.push(format!("total {scaled} {raw}"));
        }
        for (token, amount) in &ledgers.spot.token_fees_collected {
            out.push(format!("pool {token} {amount}"));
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
        out.retain(|line| !is_empty_row(line));
        out.sort();
        out
    }
}

/// The target keeps rows that are all zero, the ledger does not.
fn is_empty_row(line: &str) -> bool {
    line.starts_with("cell") && line.ends_with(" 0 0 0 0 0 0")
}

fn differences(text: &str) -> (usize, Vec<String>) {
    let (mut compared, mut failed) = (0, vec![]);
    for scenario in text.split("scenario ").skip(1) {
        let mut ops = scenario.split("\n> ");
        let head: Vec<_> = ops.next().unwrap().split(' ').collect();
        let chain = if head[3].trim() == "0" { ChainName::Local } else { ChainName::Mainnet };
        let mut run = Run { chain, height: 1, ledgers: opened(head[1], number(head[2])) };
        for (index, block) in ops.enumerate() {
            let lines: Vec<_> = block.lines().collect();
            let ours = run.reply(NOW + index as u64, lines[0]);
            // Each block starts from the stored state.
            run.ledgers = Ledgers::decode(chain, &run.ledgers.encode()).unwrap();
            // The client ID after the number of an order is in the state too.
            let theirs: Vec<_> = lines[1]
                .split("; ")
                .map(|reply| if reply.starts_with("error") { reply } else { reply.split('/').next().unwrap() })
                .collect();
            let theirs = theirs.join("; ").replace("resting", "placed").replace("filled", "placed");
            let mut target: Vec<_> = lines[2..].iter().map(|line| line.to_string()).filter(|line| !is_empty_row(line)).collect();
            target.sort();
            let state = run.state();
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
fn spot_orders_rest_trade_and_pay_as_in_the_target() {
    let (compared, failed) = differences(VECTORS);
    assert!(failed.is_empty(), "{} of {compared}\n{}", failed.len(), failed.join("\n"));
    assert_eq!(compared, VECTORS.lines().filter(|line| line.starts_with("> ")).count());
}

/// Each edit of the vectors changes the result of one operation or more.
#[test]
fn an_edited_vector_is_detected() {
    for (scenario, from, to) in [
        ("rest-and-cancel", "rest 0 101 A 1 50100 30001 30001 0 c07", "rest 0 101 A 1 50100 30001 30001 2 c07"),
        ("rest-and-trade", "pool 1 8000000", "pool 1 8000001"),
        ("deployer-share", "balance K 2 100000001968 0 0", "balance K 2 100000001967 0 0"),
        ("spot-off", "error 0x108", "error 0x195"),
        ("closed-pair", "> open 1", "> open 0"),
        ("frozen", "> freeze A 1", "> freeze A 2"),
        ("post-only-period", "> height 5001", "> height 5000"),
        ("short-base", "> fund A 1 20000000000", "> fund A 1 19999999999"),
        ("user-rates", "> rates B 0.00091 0.00033 0 1", "> rates B 0.0009 0.00033 0 1"),
        ("staked-local", "> refer B C", "> refer A C"),
        ("sub-account", "> refer C K", "> refer A K"),
    ] {
        let start = VECTORS.find(&format!("scenario {scenario} ")).unwrap();
        let end = VECTORS[start + 1..].find("scenario ").unwrap() + start + 1;
        let text = &VECTORS[start..end];
        assert_eq!(differences(text).1, Vec::<String>::new());
        assert!(text.contains(from), "{scenario}: {from}");
        assert!(!differences(&text.replacen(from, to, 1)).1.is_empty(), "{scenario}: {from}");
    }
}

/// A bid of `A` and an ask of `B` that trade 20,000 lots at 0.05 USDC.
fn traded() -> Run {
    let mut run = Run { chain: ChainName::Mainnet, height: 1, ledgers: opened("AB", 1_000_000_000_000) };
    assert_eq!(run.reply(NOW, "order A 10000:0,5000000,40000000000,2"), "placed 100");
    assert_eq!(run.reply(NOW + 1, "order B 10000:1,5000000,20000000000,2"), "placed 101");
    run
}

const BID: &str = "10000:0,5000000,20000000000,2";

#[test]
fn what_was_not_compared_refuses_the_action() {
    let bid = row(BID);
    let trigger = OrderType::Trigger { is_market: true, trigger_px: bid.price, tpsl: TriggerKind::StopLoss };
    let fee = Builder { builder: user("K"), fee: 1, shares: vec![] };
    for (order, grouping, builder, reason) in [
        (bid, Grouping::NormalTpsl, None, "order grouping on spot pairs is not implemented"),
        (bid, Grouping::P(1), None, "order grouping on spot pairs is not implemented"),
        (bid, Grouping::Na, Some(fee), "a builder fee on a spot order is not implemented"),
        (Order { order_type: trigger, ..bid }, Grouping::Na, None, "trigger orders are not implemented"),
    ] {
        assert_eq!(perp_ledger::batch(&[order], grouping, builder).unwrap_err(), reason);
    }
}

#[test]
fn what_was_not_compared_refuses_the_block() {
    type Edit = fn(&mut Run);
    let cases: [(Edit, &str); 12] = [
        (|run| run.ledgers.deployment = None, "the spot market is not known"),
        (|run| run.ledgers.quote_tokens = None, "quote_token_to_status is not known"),
        (|run| run.ledgers.perps.trading.as_mut().unwrap().fee_tiers = None, "the fees of spot trades are not known"),
        (|run| run.ledgers.perps.trading = None, "the fees of spot trades are not known"),
        (|run| run.market().pairs.pairs[0].quote = 2, "an order of a spot pair without USDC is not implemented"),
        (
            |run| _ = run.ledgers.quote_tokens.as_mut().unwrap().status.insert(1, 0),
            "an order of a spot pair of two quote tokens is not implemented",
        ),
        (|run| _ = run.market().outcome_fixed.insert(1), "an order of the token of an outcome is not implemented"),
        (|run| _ = run.market().outcome_links.insert(1, 7), "an order of the token of an outcome is not implemented"),
        (
            |run| run.ledgers.books.get_mut(&10_000).unwrap().find_order_mut(&user("A"), 100).unwrap().peer_oid = Some(7),
            "spot orders with links are not implemented",
        ),
        (
            |run| {
                let order = run.ledgers.books.get_mut(&10_000).unwrap().find_order_mut(&user("A"), 100).unwrap();
                order.builder = Some(node115_orderbook::slab::OrderBuilder { recipient: user("K"), fee: 1, shares: vec![] });
            },
            "a builder fee on a spot order is not implemented",
        ),
        (
            |run| {
                run.ledgers.vaults = crate::user_vaults::Vaults::sample();
                run.ledgers.perps.balances.insert([155; 20], 0);
            },
            "a spot order of a vault is not implemented",
        ),
        (
            |run| run.ledgers.deployment.as_mut().unwrap().spot_market.as_mut().unwrap().pairs.books[1].spot = 0,
            "spotDeploy needs one book per pair, in pair order",
        ),
    ];
    for (edit, reason) in cases {
        let mut run = traded();
        edit(&mut run);
        let signer = if reason.contains("vault") { [155; 20] } else { user("B") };
        let step = Step::Order(perp_ledger::batch(&[row(BID)], Grouping::Na, None).unwrap());
        assert_eq!(run.block(NOW + 2, signer, step).unwrap_err(), format!("action 0: {reason}"));
    }
}

/// 0x54c2af0 excludes today but includes the preceding fourteen days.
#[test]
fn the_fees_of_the_next_days_use_the_volume_of_spot_trades() {
    let day = 86_400_000;
    let next = |run: &mut Run, days: u64| run.block(NOW + days * day, user("A"), Step::Noop);
    for (elapsed, qualifies) in [(1, true), (14, true), (15, false)] {
        let mut run = traded();
        let tiers = run.ledgers.perps.trading.as_mut().unwrap().fee_tiers.as_mut().unwrap();
        tiers.vip.push(VipRow {
            rates: [0.0004, 0.0001, 0.0006, 0.0002],
            ntl_cutoff: 10_000_000,
            staking_keep_frac_for_referrer: 0.5,
        });
        assert_eq!(next(&mut run, elapsed), Ok(ActionResult::Noop));
        let t = run.ledgers.perps.trading.as_ref().unwrap();
        for who in [user("A"), user("B")] {
            let fees = t.fee_tiers.as_ref().unwrap().user_fees(
                t.base_rates(), &who, &[], crate::fee_tiers::day(NOW) + elapsed as i32, &run.ledgers.spot_trades,
            ).unwrap();
            assert_eq!(fees.user_spot_cross_rate, if qualifies { 0.0006 } else { 0.0007 });
        }
    }
    // An order without a trade has no volume.
    let mut run = Run { chain: ChainName::Mainnet, height: 1, ledgers: opened("AB", 1_000_000_000_000) };
    assert_eq!(run.reply(NOW, &format!("order A {BID}")), "placed 100");
    assert_eq!(next(&mut run, 1), Ok(ActionResult::Noop));
}

/// `0x3bf61d0` prices a token by its book, so a price from before the order is not used again.
#[test]
fn an_order_forgets_the_price_of_its_token() {
    let mut run = traded();
    run.ledgers.claims.prices.valuation = [(1, 5), (2, 6)].into();
    assert_eq!(run.reply(NOW + 2, "order A 10000:0,5000000,0,2"), "error 0x62");
    assert_eq!(run.ledgers.claims.prices.valuation.len(), 2);
    assert_eq!(run.reply(NOW + 3, &format!("order A {BID}")), "placed 102");
    assert_eq!(run.ledgers.claims.prices.valuation, [(2, 6)].into());
}
