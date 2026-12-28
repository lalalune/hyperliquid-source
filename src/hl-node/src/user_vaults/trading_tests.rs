//! Vaults that trade against the interpreted handlers of node #115.
//!
//! Each scenario of the two files is a sequence of orders and vault actions that
//! the target's code ran on state that only it has written. Here the same
//! operations go through the blocks' own entry points, and the ledger is stored
//! and read between them. Generators:
//! `research/work-items/RE-010-i3925-vaults-trading-whole-calls` and, for three
//! markets and isolated positions, `RE-010-i3925-vaults-isolated-whole-calls`, and
//! for linked orders `RE-010-i3925-vaults-linked-whole-calls`.

use super::*;
use crate::perp_ledger::PerpMarket;
use crate::trades::{TradeTerms, Trading};
use crate::{isolated_margin, leverage};
use action_wire::user::orders::{Grouping, Order, OrderType, Quantity, TimeInForce};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotBalance;
use exchange::perp_trade_limits::TradeTier;
use node115_base::bucket_guard::BucketGuard;
use node115_assets::qtys::Sz;
use node115_orderbook::Books;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};
use node115_orderbook::relations::{OrderRelations, link_peers};
use std::fmt::Write;

pub(crate) const VECTORS: &str = include_str!("../../tests/data/vault_trading_115.tsv");
pub(crate) const ISOLATED: &str = include_str!("../../tests/data/vault_isolated_115.tsv");
pub(crate) const LINKED: &str = include_str!("../../tests/data/vault_linked_115.tsv");
/// Price and size decimals. Lines about one market do not name it.
pub(crate) const ONE_MARKET: &[(u64, u8)] = &[(50_000, 2)];
pub(crate) const THREE_MARKETS: &[(u64, u8)] = &[(50_000, 2), (2_000, 1), (30_000, 0)];

pub(crate) struct World {
    pub perps: PerpLedger,
    pub books: Books<u32>,
    pub vaults: Vaults,
    pub spot: SpotClearinghouse,
    pub now: u64,
    pub made: Vec<Address>,
    pub(crate) triggers: TriggerBook,
    // The checkpoint stores no asset in a trigger. Keep it for printing the fixture.
    trigger_assets: BTreeMap<u64, u32>,
    /// Print links and counts of open orders.
    links: bool,
}

pub(crate) fn number<T: std::str::FromStr>(text: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    text.parse().unwrap()
}

fn float(text: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(text, 16).unwrap())
}

impl World {
    pub(crate) fn who(&self, text: &str) -> Address {
        match text.strip_prefix('v') {
            Some(index) => self.made[number::<usize>(index)],
            None => [u8::from_str_radix(text, 16).unwrap(); 20],
        }
    }

    fn name(&self, key: &Address) -> String {
        match self.made.iter().position(|made| made == key) {
            Some(index) => format!("v{index}"),
            None => format!("{:02x}", key[0]),
        }
    }

    /// Markets with 25x leverage.
    fn open(fields: &[&str], markets: &[(u64, u8)]) -> Self {
        let mut world = Self {
            perps: PerpLedger::default(),
            books: Books::new(),
            vaults: Vaults { last_transfer: moment(0), ..Default::default() },
            spot: SpotClearinghouse::default(),
            now: 0,
            made: Vec::new(),
            triggers: TriggerBook::new(),
            trigger_assets: BTreeMap::new(),
            links: false,
        };
        let pairs = |text: &str| -> Vec<(Address, String)> {
            let split = text.split(' ').map(|pair| pair.split_once(':').unwrap());
            split.map(|(who, value)| (world.who(who), value.to_owned())).collect()
        };
        let balances = pairs(fields[6]).into_iter().map(|(who, cash)| (who, number(&cash))).collect();
        let fee_shares = pairs(fields[4]).into_iter().map(|(who, rate)| (who, float(&rate))).collect();
        let terms = TradeTerms {
            fee_rates: [0.00045, 0.00015],
            quote_price: float(fields[2]),
            fee_shares,
            fee_remainder: world.who(fields[5]),
            max_withdraw_leverage: number(fields[3]),
        };
        let margin = MarginTier { lower_bound: 0, max_leverage: 25, maintenance_deduction: 0 };
        let perps = &mut world.perps;
        for (index, &(px, sz_decimals)) in markets.iter().enumerate() {
            let name = format!("M{index}");
            perps.markets.push(PerpMarket { name, sz_decimals, margin_table: 50, oracle_px: px, mark_px: px });
        }
        perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
        // The vectors enter behind the check of the band.
        perps.price_band = 1.0;
        perps.next_order_id = 100;
        perps.balances = balances;
        perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(3_600_000)));
        world
    }

    pub(crate) fn order(&self, fields: &[&str]) -> Order {
        let asset = number(fields[2]);
        let decimals: u32 = self.perps.markets[asset as usize].sz_decimals.into();
        Order {
            asset,
            is_buy: fields[3] == "0",
            price: Quantity::from_atoms(number::<u64>(fields[4]) * 10u64.pow(2 + decimals)).unwrap(),
            size: Quantity::from_atoms(number::<u64>(fields[5]) * 10u64.pow(8 - decimals)).unwrap(),
            reduce_only: fields[0] == "exit",
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        }
    }

    fn act(&mut self, user: Address, request: &Request) -> Result<Option<Address>, u16> {
        self.try_act(user, request).unwrap()
    }

    /// The outer error refuses the block.
    fn try_act(&mut self, user: Address, request: &Request) -> Result<Result<Option<Address>, u16>, String> {
        let (vaults, spot, now) = (&mut self.vaults, &mut self.spot, self.now);
        let triggers = &mut self.triggers;
        let run = |venue: &mut Venue, perps: &PerpLedger, _: &mut Books<u32>| {
            vaults.run(venue, triggers, perps, spot, &mut Vec::new(), ChainName::Local, user, now, request)
        };
        self.perps.with_exchange(&mut self.books, run)
    }

    fn link_children(&mut self, user: Address, asset: u32, parent: u64, children: &[u64]) {
        let book = self.books.get_mut(&asset).unwrap();
        for &child in children {
            if let Some(child) = book.find_order_mut(&user, child) {
                child.parent_oid = Some(parent);
            }
        }
        book.find_order_mut(&user, parent).unwrap().child_oids.extend(children);
    }

    /// Link the first two or three orders of a user that have no links yet.
    fn group(&mut self, user: Address, asset: u32, kind: &str) -> bool {
        let Some(book) = self.books.get_mut(&asset) else { return false };
        let alone = |o: &&OrderRecord| o.parent_oid.is_none() && o.peer_oid.is_none() && o.child_oids.is_empty();
        let mut free: Vec<_> = book.open_orders_for_user(&user).into_iter().filter(alone).map(|o| o.oid).take(3).collect();
        match (free.len(), kind) {
            (0 | 1, _) => return false,
            (_, "peers") => {
                link_peers(book, &user, free[0], free[1]);
                return true;
            }
            (_, "last") => free.reverse(),
            _ => {}
        }
        if let ("bracket", &[_, a, b]) = (kind, &free[..]) {
            link_peers(book, &user, a, b);
        }
        self.link_children(user, asset, free[0], &free[1..]);
        true
    }

    /// The reply, if the operation has one.
    pub(crate) fn run(&mut self, fields: &[&str]) -> Option<String> {
        let result = match fields[0] {
            "clock" => {
                let seconds = (number::<u64>(fields[1]) - 1) * 86_400 + number::<u64>(fields[2]);
                self.now = seconds * 1_000 + number::<u64>(fields[3]) / 1_000_000;
                return None;
            }
            "mark" => {
                let market = &mut self.perps.markets[number::<usize>(fields[1])];
                (market.oracle_px, market.mark_px) = (number(fields[2]), number(fields[2]));
                return None;
            }
            "spot" => {
                let balance = SpotBalance { total: number(fields[2]), ..Default::default() };
                self.spot.user_states.entry(self.who(fields[1])).or_default().insert(0, balance);
                return None;
            }
            "order" | "exit" => {
                let batch = perp_ledger::batch(&[self.order(fields)], Grouping::Na, None).unwrap();
                let (user, now) = (self.who(fields[1]), self.now);
                let place = |venue: &mut Venue, perps: &PerpLedger, _: &mut Books<u32>| {
                    perp_ledger::place(venue, perps, user, now, &batch, &perp_ledger::BuilderTerms::of(user))
                };
                let reply = self.perps.with_exchange(&mut self.books, place).unwrap().unwrap().remove(0);
                return Some(if reply.is_ok() { "ok" } else { "refused" }.into());
            }
            "trigger" => {
                let user = self.who(fields[1]);
                let id = self.perps.next_order_id;
                self.perps.next_order_id += 1;
                *self.perps.open_orders_mut().entry(user).or_default() += 1;
                self.trigger_assets.insert(id, number(fields[2]));
                self.triggers.insert(TriggerOrder {
                    oid: id,
                    user,
                    side: if fields[3] == "0" { Side::Bid } else { Side::Ask },
                    limit_px: Px(number(fields[4])),
                    sz: Sz(number(fields[5])),
                    trigger: TriggerCondition {
                        is_market: false,
                        trigger_px: Px(number(fields[6])),
                        tpsl: if fields[7] == "0" { Tpsl::Tp } else { Tpsl::Sl },
                    },
                    reduce_only: fields[8] == "1",
                    is_position_tpsl: false,
                    timestamp: self.now,
                    cloid: None,
                    peer_oid: None,
                });
                return Some("ok".into());
            }
            "group" => {
                let linked = self.group(self.who(fields[1]), number(fields[2]), fields[3]);
                return Some(if linked { "linked" } else { "none" }.into());
            }
            "peers" => {
                let (user, book) = (self.who(fields[1]), self.books.get_mut(&number(fields[2])).unwrap());
                let (a, b) = (number(fields[3]), number(fields[4]));
                if self.triggers.get(a).is_some() {
                    self.triggers.link_oco_peers(&user, a, b);
                } else {
                    link_peers(book, &user, a, b);
                }
                return Some("linked".into());
            }
            "children" => {
                let children: Vec<_> = fields[4].split(',').map(number).collect();
                self.link_children(self.who(fields[1]), number(fields[2]), number(fields[3]), &children);
                return Some("linked".into());
            }
            "create" => {
                let request = Request::Create {
                    name: fields[5].into(),
                    description: fields[6].into(),
                    initial_usd: number(fields[2]),
                    nonce: number(fields[4]),
                    max_usdc_fee: Some(number(fields[3])),
                };
                self.act(self.who(fields[1]), &request)
            }
            "leverage" => {
                let (asset, is_cross, leverage) = (number(fields[2]), fields[3] == "1", number(fields[4]));
                let (user, request) = (self.who(fields[1]), leverage::Request { asset, is_cross, leverage });
                let update = |venue: &mut Venue, _: &PerpLedger, _: &mut Books<u32>| {
                    leverage::update(venue, user, request)
                };
                self.perps.with_exchange(&mut self.books, update).unwrap().map(|()| None)
            }
            "margin" => {
                let (asset, ntli) = (number(fields[2]), number(fields[3]));
                let (user, request) = (self.who(fields[1]), isolated_margin::Request { asset, ntli });
                let update = |venue: &mut Venue, _: &PerpLedger, _: &mut Books<u32>| {
                    isolated_margin::update(venue, user, request)
                };
                self.perps.with_exchange(&mut self.books, update).unwrap().map(|()| None)
            }
            kind => {
                let vault = self.who(fields[2]);
                let flag = |text: &str| [Some(false), Some(true), None][number::<usize>(text)];
                let request = match kind {
                    "transfer" => {
                        Request::Transfer { vault, is_deposit: fields[3] == "1", usd: number(fields[4]) }
                    }
                    "distribute" => Request::Distribute { vault, usd: number(fields[3]) },
                    "modify" => Request::Modify {
                        vault,
                        allow_deposits: flag(fields[3]),
                        always_close_on_withdraw: flag(fields[4]),
                    },
                    _ => panic!("{kind}"),
                };
                self.act(self.who(fields[1]), &request)
            }
        };
        Some(match result {
            Ok(Some(key)) => {
                self.made.push(key);
                key.iter().map(|byte| format!("{byte:02x}")).collect()
            }
            Ok(None) => "1a2".into(),
            Err(tag) => format!("{tag:x}"),
        })
    }

    /// Through the stored form of every part.
    fn store(&mut self) {
        let mut bytes = self.perps.encode();
        bytes.extend(self.perps.encode_leverages());
        bytes.extend(Trading::encode(self.perps.trading.as_ref()));
        bytes.extend(self.vaults.encode());
        let input = &mut &bytes[..];
        self.perps = PerpLedger::decode(input).unwrap();
        self.perps.decode_leverages(input).unwrap();
        self.perps.trading = Trading::decode(input).unwrap();
        self.vaults = Vaults::decode(input).unwrap();
        assert!(input.is_empty());
    }

    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let trading = self.perps.trading.as_ref().unwrap();
        let one = self.perps.markets.len() == 1;
        for (key, cash) in &self.perps.balances {
            let name = self.name(key);
            out.push(format!("cash\t{name}\t{cash}"));
            for (asset, held) in trading.positions_of(key).filter(|(_, held)| held.size != 0) {
                out.push(match one {
                    true => format!("position\t{name}\t{}", held.size),
                    false => format!("position\t{name}\t{asset}\t{}\t{}", held.size, held.isolated_balance),
                });
            }
            let reserved = self.perps.reserved_margin(key);
            if reserved != 0 {
                out.push(format!("reserve\t{name}\t{reserved}"));
            }
        }
        for ((user, asset), choice) in self.perps.leverages.iter().filter(|_| !one) {
            let (name, isolated) = (self.name(user), u8::from(!choice.is_cross));
            out.push(format!("mode\t{name}\t{asset}\t{isolated}\t{}", choice.leverage));
        }
        for asset in 0..self.perps.markets.len() as u32 {
            for order in self.books.get(&asset).into_iter().flat_map(|book| book.open_orders()) {
                let (side, price, size) = (order.side.as_u8(), order.limit_px.0, order.sz.0);
                let market = if one { String::new() } else { format!("{asset}\t") };
                let name = self.name(&order.user);
                out.push(format!("order\t{}\t{name}\t{market}{side}\t{price}\t{size}", order.oid));
            }
        }
        if self.links {
            let opened = self.perps.open_orders().iter().filter(|(_, count)| **count != 0);
            out.extend(opened.map(|(user, count)| format!("open\t{}\t{count}", self.name(user))));
            for order in self.triggers.iter() {
                let (oid, name) = (order.oid, self.name(&order.user));
                let asset = self.trigger_assets[&oid];
                let (side, px, size) = (order.side.as_u8(), order.limit_px.0, order.sz.0);
                out.push(format!("stored\t{oid}\t{name}\t{asset}\t{side}\t{px}\t{size}\t{}", order.trigger.trigger_px.0));
                let parent = self.books.get(&asset).into_iter().flat_map(|book| book.open_orders())
                    .find(|row| row.user == order.user && row.child_oids.contains(&oid)).map(|row| row.oid);
                if parent.is_some() || order.peer_oid.is_some() {
                    let id = |id: Option<u64>| id.map_or("-".into(), |id| id.to_string());
                    out.push(format!("link\t{oid}\t{}\t{}\t-", id(parent), id(order.peer_oid)));
                }
            }
            for order in (0..self.perps.markets.len() as u32).filter_map(|asset| self.books.get(&asset)).flat_map(|b| b.open_orders()) {
                let id = |id: Option<u64>| id.map_or("-".into(), |id| id.to_string());
                let children: Vec<_> = order.child_oids.iter().map(u64::to_string).collect();
                let children = if children.is_empty() { "-".into() } else { children.join(",") };
                let (parent, peer) = (id(order.parent_oid), id(order.peer_oid));
                if [&parent, &peer, &children].iter().any(|text| *text != "-") {
                    out.push(format!("link\t{}\t{parent}\t{peer}\t{children}", order.oid));
                }
            }
        }
        for (key, row) in &self.vaults.rows {
            let flags = [row.closed, row.allow_deposits, row.always_close_on_withdraw, row.borrow_lend_enabled];
            let flags: String = flags.iter().map(|&flag| format!("{:02x}", u8::from(flag))).collect();
            out.push(format!("vault\t{}\t{flags}", self.name(key)));
            for (user, entry) in &row.entries {
                let (weight, basis, net) = (entry.weight.to_bits(), entry.deposited_u64, entry.net_i64);
                let (vault, user) = (self.name(key), self.name(user));
                out.push(format!("entry\t{vault}\t{user}\t{weight:016x}\t{basis}\t{net}"));
            }
        }
        out.push(format!("sums\t{}\t{}", trading.aggregate_for_test(), trading.fee_value()));
        out
    }
}

/// What an operation changes, sorted. The target's calls of the cancellation
/// (`0x23cdb30`) and of the closing order (`0x23ebea0`) show here only in what
/// they change.
fn sorted(lines: &str) -> Vec<&str> {
    let call = |line: &&str| !line.starts_with("cancel\t") && !line.starts_with("close\t");
    let mut lines: Vec<_> = lines.lines().filter(call).collect();
    lines.sort_unstable();
    lines
}

fn replay(vectors: &str, markets: &[(u64, u8)]) -> ([usize; 2], Vec<String>) {
    replay_with(vectors, markets, |_| true, |world, fields| {
        let reply = world.run(fields);
        world.store();
        reply
    })
}

/// Counts of scenarios and operations, and the first difference of each scenario
/// that has one. `run` gives the reply to an operation.
pub(crate) fn replay_with(
    vectors: &str,
    markets: &[(u64, u8)],
    named: impl Fn(&str) -> bool,
    mut run: impl FnMut(&mut World, &[&str]) -> Option<String>,
) -> ([usize; 2], Vec<String>) {
    let (mut scenarios, mut operations, mut differs) = (0, 0, Vec::new());
    for scenario in vectors.split("scenario\t").skip(1).filter(|text| named(text)) {
        let mut steps = scenario.split("\n> ");
        let (header, start) = steps.next().unwrap().split_once('\n').unwrap();
        let fields: Vec<_> = std::iter::once("scenario").chain(header.split('\t')).collect();
        let mut world = World::open(&fields, markets);
        world.links = vectors.contains("\n+open\t");
        let mut before = world.lines();
        assert_eq!(sorted(&before.join("\n")), sorted(start), "{header}");
        scenarios += 1;
        for step in steps {
            let (operation, expected) = step.split_once('\n').unwrap_or((step, ""));
            let mut fields: Vec<_> = operation.split('\t').collect();
            match fields[0] {
                "order" if markets.len() == 1 => fields.insert(2, "0"),
                "mark" if markets.len() == 1 => fields.insert(1, "0"),
                _ => {}
            }
            let reply = run(&mut world, &fields);
            let mut printed = String::new();
            if let Some(reply) = reply {
                writeln!(printed, "reply\t{reply}").unwrap();
            }
            let after = world.lines();
            for line in before.iter().filter(|line| !after.contains(line)) {
                writeln!(printed, "-{line}").unwrap();
            }
            for line in after.iter().filter(|line| !before.contains(line)) {
                writeln!(printed, "+{line}").unwrap();
            }
            before = after;
            operations += 1;
            if sorted(&printed) != sorted(expected.trim_end()) {
                differs.push(format!("{header}\n> {operation}\n#115:\n{expected}\nhere:\n{printed}"));
                break;
            }
        }
    }
    ([scenarios, operations], differs)
}

#[test]
fn vaults_that_trade_match_the_handlers_of_node_115() {
    for (vectors, markets, expected) in
        [(VECTORS, ONE_MARKET, [44, 1280]), (ISOLATED, THREE_MARKETS, [49, 1893]), (LINKED, THREE_MARKETS, [55, 3268])]
    {
        let (counts, differs) = replay(vectors, markets);
        assert!(differs.is_empty(), "{} scenarios differ\n{}", differs.len(), differs.join("\n\n"));
        assert_eq!(counts, expected);
    }
}

/// Direct #115 calls to 0x44a9430 on the state of the isolated sequences.
/// Read back the ledger before each projection, including after price changes.
#[test]
fn vault_equity_matches_node_115_with_cross_and_isolated_positions() {
    let mut compared = 0;
    for line in include_str!("../../tests/data/vault_position_equity_115.tsv").lines() {
        let mut amounts = line.split('\t');
        let name = amounts.next().unwrap();
        let named = |text: &str| text.split('\t').next() == Some(name);
        let (counts, differs) = replay_with(ISOLATED, THREE_MARKETS, named, |world, fields| {
            let result = world.run(fields);
            world.store();
            let expected = amounts.next().unwrap();
            let rows = world.vaults.summaries(&world.perps, &world.spot).unwrap();
            if expected == "-" {
                assert!(rows.is_empty());
            } else {
                let value = number::<i64>(expected);
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].vault_address, world.who("v0"));
                assert_eq!(rows[0].tvl, value as f64 / 1e6, "{name} {fields:?}");
                compared += 1;
            }
            result
        });
        assert!(differs.is_empty(), "{}", differs.join("\n\n"));
        assert_eq!(counts[0], 1);
        assert!(amounts.next().is_none());
    }
    assert_eq!(compared, 95);
}

/// A missing child makes the cancellation unsafe. Refuse it before removing
/// the parent or the remaining trigger.
#[test]
fn a_missing_trigger_child_refuses_the_block_before_cancelling() {
    let named = |text: &str| text.starts_with("stored_child\t");
    let refused = std::cell::Cell::new(0);
    replay_with(LINKED, THREE_MARKETS, named, |world, fields| {
        if fields[..] != ["transfer", "a1", "v0", "0", "0"] {
            return world.run(fields);
        }
        world.triggers.cancel(&world.who("v0"), 109).unwrap();
        // This exercises the inner callback. A fatal error discards the
        // working block at its caller. Here check the cancellation itself.
        let orders = |w: &World| w.lines().into_iter().filter(|line| {
            matches!(line.split('\t').next(), Some("open" | "stored" | "order" | "link" | "reserve"))
        }).collect::<Vec<_>>();
        let before = orders(world);
        let request = Request::Transfer { vault: world.who("v0"), is_deposit: false, usd: 0 };
        let error = world.try_act(world.who("a1"), &request).unwrap_err();
        assert_eq!(error, "cancelling an order of a vault with these links is not implemented");
        assert_eq!(before, orders(world));
        refused.set(refused.get() + 1);
        None
    });
    assert_eq!(refused.get(), 1);
}

/// One changed digit of any kind of line is a difference.
#[test]
fn a_changed_digit_of_the_vectors_is_reported() {
    let kinds = ["reply\t1a2", "+cash", "+position", "+reserve", "+order", "+vault", "+entry", "+sums", "+mode"];
    let links = ["-link", "+link", "+open", "-order"];
    for (vectors, markets, kinds) in
        [(VECTORS, ONE_MARKET, &kinds[..8]), (ISOLATED, THREE_MARKETS, &kinds[..]), (LINKED, THREE_MARKETS, &links[..])]
    {
        for kind in kinds {
            let line = vectors.rfind(&format!("\n{kind}")).unwrap() + 1;
            let end = line + vectors[line..].find('\n').unwrap();
            let digit = line + vectors[line..end].rfind(|c: char| c.is_ascii_digit()).unwrap();
            let changed = if &vectors[digit..=digit] == "1" { "2" } else { "1" };
            let vectors = [&vectors[..digit], changed, &vectors[digit + 1..]].concat();
            assert_eq!(replay(&vectors, markets).1.len(), 1, "{kind}");
        }
    }
}

#[test]
fn vault_withdrawal_rejects_a_foreign_or_one_way_trigger_peer() {
    let vectors = include_str!("../../tests/data/vault_trigger_peer_115.tsv");
    for foreign in [false, true] {
        let checked = std::cell::Cell::new(false);
        replay_with(vectors, THREE_MARKETS, |s| s.starts_with("child_108\t"), |world, fields| {
            if fields != ["transfer", "a1", "v0", "0", "0"] {
                return world.run(fields);
            }
            let mut survivor = world.triggers.get(109).unwrap().clone();
            if foreign {
                survivor.user = world.who("a1");
            } else {
                survivor.peer_oid = None;
            }
            world.triggers.insert(survivor);
            let orders = |w: &World| w.lines().into_iter().filter(|line| {
                matches!(line.split('\t').next(), Some("open" | "stored" | "order" | "link" | "reserve"))
            }).collect::<Vec<_>>();
            let before = orders(world);
            let request = Request::Transfer { vault: world.who("v0"), is_deposit: false, usd: 0 };
            let error = world.try_act(world.who("a1"), &request).unwrap_err();
            assert!(error.contains("these links"));
            assert_eq!(orders(world), before);
            checked.set(true);
            None
        });
        assert!(checked.get());
    }
}

/// The #115 summary and follower walks both enter 0x44a9430 once for
/// each child. The child keys are trading accounts, not rows to recurse into.
#[test]
fn parent_vault_equity_and_follower_use_direct_child_accounts() {
    use crate::spot_state::decimal;
    let mut compared = 0;
    for line in include_str!("../../tests/data/vault_parent_equity_115.tsv").lines() {
        let mut amounts = line.split('\t');
        let name = amounts.next().unwrap();
        let named = |text: &str| text.split('\t').next() == Some(name);
        let (counts, differs) = replay_with(ISOLATED, THREE_MARKETS, named, |world, fields| {
            let result = world.run(fields);
            world.store();
            let expected = amounts.next().unwrap();
            if expected == "-" {
                assert!(world.made.is_empty());
                return result;
            }
            let (gross, share) = expected.split_once(':').unwrap();
            let (gross, share) = (number::<i64>(gross), number::<i64>(share));
            let key = world.who("v0");
            let children = ["a1", "c1", "c2"].map(|id| world.who(id));
            let parent = world.vaults.rows.get_mut(&key).unwrap();
            parent.mode = 2;
            parent.children = children.into();
            let report = world.vaults.summaries(&world.perps, &world.spot).unwrap();
            assert_eq!(report.len(), 1);
            assert_eq!(report[0].tvl, gross as f64 / 1e6, "{name} {fields:?}");
            let follower = world.who("b0");
            let rows = world.vaults.equities(&follower, &world.perps, &world.spot).unwrap();
            if share == 0 {
                assert!(rows.is_empty());
            } else {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].equity, decimal(share as f64 / 1e6), "{name} {fields:?}");
            }
            assert_eq!(world.vaults.web_data(&follower, &world.perps, &world.spot).unwrap().1, share as f64 / 1e6);
            let parent = world.vaults.rows.get_mut(&key).unwrap();
            parent.mode = 0;
            parent.children.clear();
            compared += 1;
            result
        });
        assert!(differs.is_empty(), "{}", differs.join("\n\n"));
        assert_eq!(counts[0], 1);
        assert!(amounts.next().is_none());
    }
    assert_eq!(compared, 95);
}
