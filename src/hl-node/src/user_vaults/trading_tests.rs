//! Vaults that trade against the interpreted handlers of node #115.
//!
//! Each scenario of `vault_trading_115.tsv` is a sequence of orders and vault
//! actions that the target's code ran on state that only it has written. Here
//! the same operations go through the blocks' own entry points, and the ledger
//! is stored and read between them. Generator:
//! `research/work-items/RE-010-i3925-vaults-trading-whole-calls`.

use super::*;
use crate::perp_ledger::PerpMarket;
use crate::trades::{TradeTerms, Trading};
use action_wire::user::orders::{Grouping, Order, OrderType, Quantity, TimeInForce};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotBalance;
use exchange::perp_trade_limits::TradeTier;
use node115_base::bucket_guard::BucketGuard;
use node115_orderbook::Books;
use std::fmt::Write;

const VECTORS: &str = include_str!("../../tests/data/vault_trading_115.tsv");

struct World {
    perps: PerpLedger,
    books: Books<u32>,
    vaults: Vaults,
    spot: SpotClearinghouse,
    now: u64,
    made: Vec<Address>,
}

fn number<T: std::str::FromStr>(text: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    text.parse().unwrap()
}

fn float(text: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(text, 16).unwrap())
}

impl World {
    fn who(&self, text: &str) -> Address {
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

    /// One market at 50,000 with 25x leverage.
    fn open(fields: &[&str]) -> Self {
        let mut world = Self {
            perps: PerpLedger::default(),
            books: Books::new(),
            vaults: Vaults { last_transfer: moment(0), ..Default::default() },
            spot: SpotClearinghouse::default(),
            now: 0,
            made: Vec::new(),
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
        let (name, sz_decimals) = ("ABC".into(), 2);
        perps.markets.push(PerpMarket { name, sz_decimals, margin_table: 50, oracle_px: 50_000, mark_px: 50_000 });
        perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
        // The vectors enter behind the check of the band.
        perps.price_band = 1.0;
        perps.next_order_id = 100;
        perps.balances = balances;
        perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(3_600_000)));
        world
    }

    fn act(&mut self, user: Address, request: &Request) -> Result<Option<Address>, u16> {
        let (vaults, spot, now) = (&mut self.vaults, &mut self.spot, self.now);
        let run = |venue: &mut Venue, perps: &PerpLedger, _: &mut Books<u32>| {
            vaults.run(venue, perps, spot, &mut Vec::new(), ChainName::Local, user, now, request)
        };
        self.perps.with_exchange(&mut self.books, run).unwrap()
    }

    /// The reply, if the operation has one.
    fn run(&mut self, fields: &[&str]) -> Option<String> {
        let result = match fields[0] {
            "clock" => {
                let seconds = (number::<u64>(fields[1]) - 1) * 86_400 + number::<u64>(fields[2]);
                self.now = seconds * 1_000 + number::<u64>(fields[3]) / 1_000_000;
                return None;
            }
            "mark" => {
                let market = &mut self.perps.markets[0];
                (market.oracle_px, market.mark_px) = (number(fields[1]), number(fields[1]));
                return None;
            }
            "spot" => {
                let balance = SpotBalance { total: number(fields[2]), ..Default::default() };
                self.spot.user_states.entry(self.who(fields[1])).or_default().insert(0, balance);
                return None;
            }
            "order" => {
                let order = Order {
                    asset: 0,
                    is_buy: fields[2] == "0",
                    price: Quantity::from_atoms(number::<u64>(fields[3]) * 10_000).unwrap(),
                    size: Quantity::from_atoms(number::<u64>(fields[4]) * 1_000_000).unwrap(),
                    reduce_only: false,
                    order_type: OrderType::Limit(TimeInForce::Gtc),
                    cloid: None,
                };
                let batch = perp_ledger::batch(&[order], Grouping::Na, false).unwrap();
                let (user, now) = (self.who(fields[1]), self.now);
                let place = |venue: &mut Venue, perps: &PerpLedger, _: &mut Books<u32>| {
                    perp_ledger::place(venue, perps, user, now, &batch)
                };
                let reply = self.perps.with_exchange(&mut self.books, place).unwrap().unwrap().remove(0);
                return Some(if reply.is_ok() { "ok" } else { "refused" }.into());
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
        for (key, cash) in &self.perps.balances {
            let name = self.name(key);
            out.push(format!("cash\t{name}\t{cash}"));
            for (_, held) in trading.positions_of(key).filter(|(_, held)| held.size != 0) {
                out.push(format!("position\t{name}\t{}", held.size));
            }
            let reserved = self.perps.reserved_margin(key);
            if reserved != 0 {
                out.push(format!("reserve\t{name}\t{reserved}"));
            }
        }
        for order in self.books.get(&0).into_iter().flat_map(|book| book.open_orders()) {
            let (side, price, size) = (order.side.as_u8(), order.limit_px.0, order.sz.0);
            out.push(format!("order\t{}\t{}\t{side}\t{price}\t{size}", order.oid, self.name(&order.user)));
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

/// Counts of scenarios and operations, and the first difference of each scenario
/// that has one.
fn replay(vectors: &str) -> ([usize; 2], Vec<String>) {
    let (mut scenarios, mut operations, mut differs) = (0, 0, Vec::new());
    for scenario in vectors.split("scenario\t").skip(1) {
        let mut steps = scenario.split("\n> ");
        let (header, start) = steps.next().unwrap().split_once('\n').unwrap();
        let fields: Vec<_> = std::iter::once("scenario").chain(header.split('\t')).collect();
        let mut world = World::open(&fields);
        let mut before = world.lines();
        assert_eq!(sorted(&before.join("\n")), sorted(start), "{header}");
        scenarios += 1;
        for step in steps {
            let (operation, expected) = step.split_once('\n').unwrap_or((step, ""));
            let reply = world.run(&operation.split('\t').collect::<Vec<_>>());
            world.store();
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
    let (counts, differs) = replay(VECTORS);
    assert!(differs.is_empty(), "{} scenarios differ\n{}", differs.len(), differs.join("\n\n"));
    assert_eq!(counts, [44, 1280]);
}

/// One changed digit of any kind of line is a difference.
#[test]
fn a_changed_digit_of_the_vectors_is_reported() {
    for kind in ["reply\t1a2", "+cash", "+position", "+reserve", "+order", "+vault", "+entry", "+sums"] {
        let line = VECTORS.rfind(&format!("\n{kind}")).unwrap() + 1;
        let end = line + VECTORS[line..].find('\n').unwrap();
        let digit = line + VECTORS[line..end].rfind(|c: char| c.is_ascii_digit()).unwrap();
        let changed = if &VECTORS[digit..=digit] == "1" { "2" } else { "1" };
        let vectors = [&VECTORS[..digit], changed, &VECTORS[digit + 1..]].concat();
        assert_eq!(replay(&vectors).1.len(), 1, "{kind}");
    }
}
