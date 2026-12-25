//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-borrow-lend-step/verify.py, and by
//! research/work-items/RE-010-node115-backstop-repayment/verify.py for the joined steps.

use std::collections::BTreeMap;

use action_wire::eip712::ChainSelector;
use exchange::assets::{PerpMeta, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::backstop_order::BackstopRequest;
use exchange::backstop_repayment::SpotWallet;
use exchange::bole_position::{Leg, Position, UserPositions};
use exchange::borrow_lend_step::*;
use exchange::liquidation_step::*;
use exchange::liquidation_trades::LiquidationTrade;
use exchange::oracle_refresh::{PriceSources, StepClock};
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::SpotView;
use exchange::set_bole::{LiquidatorToken, SYSTEM_USER};
use exchange::token_scaling::TokenDecimals;

/// What verify.py puts on hold in each of the liquidator's spot balances.
const ON_HOLD: u64 = 0x5555;

const PAIRS: [(u64, u64); 4] = [(1, 0), (2, 0), (3, 0), (5, 0)];

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(' ').filter(|row| *row != "-" && !row.is_empty())
}

fn entries(text: &str) -> impl Iterator<Item = (u64, &str)> {
    words(text).map(|row| {
        let (key, value) = row.split_once(':').unwrap();
        (number(key), value)
    })
}

fn amounts(text: &str) -> BTreeMap<u64, u64> {
    entries(text).map(|(key, row)| (key, number(row))).collect()
}

/// Addresses are written without leading zeros.
fn address(text: &str) -> [u8; 20] {
    let mut user = [0; 20];
    let text = format!("{text:0>40}");
    for (at, byte) in user.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap();
    }
    user
}

fn short(user: &[u8; 20]) -> String {
    let text: String = user.iter().map(|byte| format!("{byte:02x}")).collect();
    text.trim_start_matches('0').to_owned()
}

fn accounts(text: &str) -> Accounts {
    let account = |row: &str| {
        let (user, held) = row.split_once('=').unwrap();
        let mut positions = UserPositions::new();
        for row in held.split(',').filter(|row| *row != "-") {
            let (token, row) = row.split_once(':').unwrap();
            let row: Vec<u64> = row.split('/').map(number).collect();
            let leg = |at| Leg {
                carried: row[at],
                shares: row[at + 1],
            };
            let position = Position {
                borrow: leg(0),
                supply: leg(2),
            };
            positions.insert(number(token), position);
        }
        (address(user), positions)
    };
    words(text).map(account).collect()
}

/// What `refresh.reserve` in verify.py makes, around the LTV, the price, the cash and two bounds.
fn plain(row: &[&str]) -> String {
    let one = 100_000_000_000_000u64;
    let [ltv, px, cash, low, high] = row else {
        panic!("{row:?}")
    };
    let borrow = format!("30000000000/1/2/{one}/100000000000/3/4/{one}");
    let curve = format!("0/{one}/{}/{}", one / 20, one / 10 * 8);
    format!("{ltv}/{px}/{cash}/5/0/{low}/{high}/{borrow}/{curve}/16602608/2000/700000000")
}

fn reserves(text: &str) -> BTreeMap<u64, Reserve> {
    let reserve = |(token, row): (u64, &str)| {
        let fields: Vec<_> = row.split('/').collect();
        let full = match fields.len() {
            5 => plain(&fields),
            _ => row.to_owned(),
        };
        let (ltv, row) = full.split_once('/').unwrap();
        let w: Vec<u64> = row.split('/').map(number).collect();
        let side = |at: usize| ShareState {
            total_shares: w[at],
            mint_cap: w[at + 1],
            user_mint_cap: w[at + 2],
            index: w[at + 3],
        };
        let reserve = Reserve {
            ltv: (ltv != "-").then(|| number(ltv)),
            oracle_px: w[0],
            balances: [w[1], w[2], w[3]],
            min_oracle_px: w[4],
            max_oracle_px: w[5],
            borrow_state: side(6),
            supply_state: side(10),
            rate_curve: [w[14], w[15], w[16], w[17]],
            last_accrual: [18, 19, 20].map(|at| w[at] as u32),
        };
        (token, reserve)
    };
    entries(text).map(reserve).collect()
}

fn shown_counts(counts: &LiquidationCounts) -> String {
    let group = |g: &Outcomes| [g.planned, g.healthy, g.recovered, g.confirmed, g.remained];
    let mut all = vec![counts.checks, counts.cancellations];
    all.extend(group(&counts.part));
    all.extend(group(&counts.everything));
    all.iter().map(u64::to_string).collect::<Vec<_>>().join("/")
}

struct Host {
    /// The mode of an account and the answers about its perps.
    checked: BTreeMap<[u8; 20], (u8, [bool; 2])>,
    /// The debt left when the orders of an account are removed.
    left: BTreeMap<[u8; 20], u64>,
    asked: BTreeMap<[u8; 20], usize>,
    balances: BTreeMap<u64, u64>,
    debt: Option<u64>,
    /// Whether the liquidator's repayments and supplies run, or a stand-in.
    joined: bool,
    calls: Vec<String>,
}

impl LiquidationHost for Host {
    fn is_checked(&self, user: &[u8; 20]) -> bool {
        self.checked.get(user).is_some_and(|(mode, _)| *mode == 4)
    }

    fn perps_at_risk(&mut self, user: &[u8; 20]) -> bool {
        self.calls.push(format!("margin:{}", short(user)));
        let asked = self.asked.entry(*user).or_default();
        *asked += 1;
        self.checked[user].1[*asked - 1]
    }

    fn cancel_orders(&mut self, user: &[u8; 20], accounts: &mut Accounts) {
        self.calls.push(format!("cancel:{}", short(user)));
        if let Some(left) = self.left.get(user) {
            let account = accounts.get_mut(user).unwrap();
            account.get_mut(&0).unwrap().borrow.shares = *left;
        }
    }

    fn settle(&mut self, user: &[u8; 20], trades: &[LiquidationTrade], part: bool) {
        let shown = trades.iter().map(|t| {
            let row = [t.pair as u64, t.size, t.px, t.value, t.oracle_px, t.order];
            row.map(|word| word.to_string()).join(":")
        });
        let shown = shown.collect::<Vec<_>>().join("+");
        let part = if part { "part" } else { "all" };
        self.calls
            .push(format!("trades:{}:{part}:{shown}", short(user)));
    }
}

impl SpotWallet for Host {
    fn available(&self, token: u64) -> u64 {
        let total = self.balances.get(&token).copied().unwrap_or(0);
        total.saturating_sub(ON_HOLD)
    }

    fn debit(&mut self, token: u64, amount: u64) {
        self.calls.push(format!("debit:{token}:{amount}"));
        *self.balances.get_mut(&token).unwrap() -= amount;
    }

    fn count_move(&mut self, token: u64) {
        self.calls.push(format!("move:{token}"));
    }
}

impl BorrowLendHost for Host {
    fn balances(&self) -> &BTreeMap<u64, u64> {
        &self.balances
    }

    fn credit(&mut self, token: u64, amount: u64) {
        self.calls.push(format!("credit:{token}:{amount}"));
        let balance = self.balances.get_mut(&token).unwrap();
        *balance = balance.saturating_add(amount);
    }

    /// The order fills at once; what it costs is left out.
    fn trade(&mut self, request: &BackstopRequest, _: &mut BorrowLendState) {
        let BackstopRequest {
            token,
            sell,
            amount,
            interval_s,
        } = *request;
        let side = if sell { "sell" } else { "buy" };
        let interval = interval_s.to_bits();
        self.calls
            .push(format!("{side}:{token}:{amount}:{interval:x}"));
        let balance = self.balances.get_mut(&token).unwrap();
        *balance = if sell {
            balance.saturating_sub(amount)
        } else {
            balance.saturating_add(amount)
        };
    }

    fn after_trading(
        &mut self,
        state: &mut BorrowLendState,
        tokens: &[TokenDecimals],
        now: [u32; 3],
    ) -> Result<(), StepFault> {
        if self.joined {
            return state.repay_and_supply(tokens, now, self);
        }
        self.calls.push("pass".into());
        if let Some(debt) = self.debt {
            let own = state.liquidation.accounts.get_mut(&SYSTEM_USER).unwrap();
            own.get_mut(&0).unwrap().borrow.shares = debt;
        }
        Ok(())
    }
}

fn check(line: &str, joined: bool) -> bool {
    let f: Vec<_> = line.split('\t').collect();
    let clock: Vec<_> = f[0].split(':').collect();
    let now: Vec<u32> = clock[0].split('/').map(number).collect();
    let setting: Vec<_> = f[1].split(':').collect();
    let (mut tokens, mut token_spots) = (Vec::new(), Vec::<Vec<usize>>::new());
    for row in setting[4].split(',') {
        let row: Vec<_> = row.split('/').collect();
        tokens.push(SpotTokenMeta {
            sz_decimals: number(row[0]),
            wei_decimals: number(row[1]),
        });
        let listed = row[2].split('+').filter(|pair| !pair.is_empty());
        token_spots.push(listed.map(number).collect());
    }
    let pair = |(base, quote)| SpotPairMeta {
        base: Token(base),
        quote: Token(quote),
    };
    let meta = SpotMeta::new(PAIRS.map(pair).to_vec(), tokens);
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &amounts(f[2]),
    };
    let sources = PriceSources {
        chain: ChainSelector::Mainnet,
        spot: &spot,
        native_token: None,
        perps: &PerpMeta::default(),
        perp_prices: &[],
        usdt_usdc_px: 1.0,
        native_px: 1.0,
    };
    let cap = |(token, cap)| {
        let row = LiquidatorToken {
            cap: Some(cap),
            min_px: 1,
            max_px: 2,
        };
        (token, row)
    };
    let caps = amounts(f[6]).into_iter().map(cap).collect();
    let mut host = Host {
        checked: BTreeMap::new(),
        left: BTreeMap::new(),
        asked: BTreeMap::new(),
        balances: amounts(f[7]),
        debt: (f[8] != "-").then(|| number(f[8])),
        joined,
        calls: Vec::new(),
    };
    for row in words(f[5]) {
        let (user, row) = row.split_once('=').unwrap();
        let row: Vec<_> = row.split(':').collect();
        let user = address(user);
        host.checked
            .insert(user, (number(row[0]), [row[1] == "1", row[2] == "1"]));
        if let Some((_, left)) = row[3].split_once('/') {
            host.left.insert(user, number(left));
        }
    }
    let mut state = BorrowLendState {
        clock: StepClock {
            interval_ms: number(clock[1]),
            last: number(clock[2]),
        },
        reserves: reserves(f[3]),
        fee_rate: number(setting[3]),
        liquidation: LiquidationState {
            enabled: setting[0] == "1",
            accounts: accounts(f[4]),
            next_order: 70,
            ..Default::default()
        },
        short_limit: number(setting[2]),
        short: setting[1] == "1",
    };
    let found = borrow_lend_step(
        &mut state,
        &sources,
        &caps,
        now.try_into().unwrap(),
        &mut host,
    );
    if f[9].starts_with("panic:") {
        assert!(found.is_err(), "{line}");
        return false;
    }
    let liquidation = &state.liquidation;
    let result = format!(
        "{}:{}:{}:{}:{}",
        u8::from(found.unwrap().is_some()),
        state.clock.last,
        u8::from(liquidation.enabled),
        u8::from(state.short),
        liquidation.next_order
    );
    assert_eq!(result, f[9], "{line}");
    assert_eq!(host.calls, words(f[10]).collect::<Vec<_>>(), "{line}");
    let mut expected = reserves(f[3]);
    expected.extend(reserves(f[11]));
    assert_eq!(state.reserves, expected, "{line}");
    assert!(liquidation.accounts == accounts(f[12]), "{line}");
    assert_eq!(host.balances, amounts(f[13]), "{line}");
    let refused: Vec<_> = liquidation.refused.iter().map(short).collect();
    assert_eq!(refused, words(f[14]).collect::<Vec<_>>(), "{line}");
    assert_eq!(shown_counts(&liquidation.total), f[15], "{line}");
    true
}

#[test]
fn whole_steps_match_the_target() {
    let rows = include_str!("data/borrow_lend_step.tsv").lines().skip(1);
    let finished: Vec<_> = rows.map(|line| check(line, false)).collect();
    let panics = finished.iter().filter(|finished| !**finished).count();
    assert_eq!((finished.len(), panics), (567, 6));
}

#[test]
fn joined_steps_match_the_target() {
    let rows = include_str!("data/borrow_lend_step_joined.tsv")
        .lines()
        .skip(1);
    let finished: Vec<_> = rows.map(|line| check(line, true)).collect();
    let panics = finished.iter().filter(|finished| !**finished).count();
    assert_eq!((finished.len(), panics), (433, 8));
}
