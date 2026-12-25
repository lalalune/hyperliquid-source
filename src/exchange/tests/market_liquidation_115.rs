//! The market liquidations of the risk step, `0x2bf58f1..0x2bf6d66`, interpreted from node #115's
//! bytes, against `exchange::market_liquidation`. The lines come from
//! `research/work-items/RE-007-node115-i3916-market-liquidation`: name | inputs | what the target did.

#[path = "../../clearinghouse/tests/risk_case_115/mod.rs"]
mod risk_case_115;

use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::oracle_close::PerpClearinghouseState;
use clearinghouse::Address;
use exchange::liquidation_step::{LiquidationCounts, Outcomes};
use exchange::market_liquidation::{
    market_liquidations, AccountCheck, AccountMode, LiquidationOrder, MarketHost, MarketInput,
    MarketState, MarketStop,
};
use exchange::takeover_step::dex_address;
use risk_case_115::{location, push, push_state, read_case, Words};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-market-liquidation/vectors.txt"
);

/// The time of the step. Which one it is does not matter.
const NOW: i128 = 1 << 60;

/// What the interpreted cases put in place of the callees.
struct Host {
    modes: BTreeMap<Address, u8>,
    checks: BTreeMap<Address, AccountCheck>,
    /// Cash that the check brings to the cross account.
    paid: BTreeMap<Address, i64>,
    /// Hundredths of each order that are filled, in turn. -1 is an error.
    fills: Vec<i64>,
    orders: Vec<LiquidationOrder>,
    checked: Vec<(Address, bool)>,
}

impl MarketHost for Host {
    fn mode(&self, user: &Address) -> AccountMode {
        match self.modes.get(user) {
            Some(3) => AccountMode::Three,
            Some(4) => AccountMode::Four,
            _ => AccountMode::Other,
        }
    }

    fn check(
        &mut self,
        ch: &mut PerpClearinghouseState,
        _: &mut MarketState<'_>,
        user: &Address,
        with_borrow_lend: bool,
    ) -> AccountCheck {
        self.checked.push((*user, with_borrow_lend));
        if let Some(paid) = self.paid.get(user) {
            ch.accounts.get_mut(user).expect("an account").cross_balance += paid;
        }
        self.checks
            .get(user)
            .cloned()
            .unwrap_or(AccountCheck::Healthy)
    }

    fn place(&mut self, ch: &mut PerpClearinghouseState, _: &mut MarketState<'_>, order: LiquidationOrder) {
        let share = self.fills[self.orders.len() % self.fills.len()];
        self.orders.push(order);
        if share < 0 {
            return;
        }
        let filled = (i128::from(order.size()) * i128::from(share) / 100) as i64;
        let change = if order.sells() {
            filled.wrapping_neg()
        } else {
            filled
        };
        let mark = ch.oracle_rows[(order.asset % 10_000) as usize].mark_px;
        let account = ch.accounts.get_mut(&order.user).expect("an account");
        let position = account.positions.get_mut(&order.asset).expect("a position");
        position.szi = position.szi.wrapping_add(change);
        let money = if position.is_isolated {
            &mut position.raw_usd
        } else {
            &mut account.cross_balance
        };
        *money = money.wrapping_sub(change.wrapping_mul(mark));
    }
}

fn outcomes(values: [u64; 5]) -> Outcomes {
    let [planned, healthy, recovered, confirmed, remained] = values;
    Outcomes {
        planned,
        healthy,
        recovered,
        confirmed,
        remained,
    }
}

fn push_outcomes(out: &mut String, o: &Outcomes) {
    push(
        out,
        format_args!(
            "{} {} {} {} {}",
            o.planned, o.healthy, o.recovered, o.confirmed, o.remained
        ),
    );
}

fn push_users<'a>(out: &mut String, name: &str, users: impl ExactSizeIterator<Item = &'a Address>) {
    push(out, format_args!("{name} {}", users.len()));
    users.for_each(|user| push(out, user[0]));
}

fn outcome(line: &str) -> String {
    let mut w = Words(line.split_whitespace());
    let mut case = read_case(&mut w);
    // The lines have one byte an address, and the DEX's own address starts with 0x40.
    let own = dex_address(case.ch.dex_id);
    let address = |user: Address| if user == [0x40; 20] { own } else { user };
    case.ch.accounts = case
        .ch
        .accounts
        .into_iter()
        .map(|(user, a)| (address(user), a))
        .collect();
    case.ch.open_orders = case
        .ch
        .open_orders
        .into_iter()
        .map(|(user, o)| (address(user), o))
        .collect();
    for users in [&mut case.ch.active_users, &mut case.ch.touched_users] {
        *users = std::mem::take(users).into_iter().map(address).collect();
    }
    let accounts: BTreeSet<_> = w.list(Words::user).into_iter().map(address).collect();
    let allowed_liquidators: BTreeSet<_> = w.list(Words::user).into_iter().map(address).collect();
    let quote_token = w.next();
    let quote_reserve = w.list(Words::next::<u64>).contains(&quote_token);
    let cooldown = u64::try_from(w.next::<i128>()).ok().map(f64::from_bits);
    let testnet = w.next::<u8>() != 0;
    let unchecked = [w.next::<u8>() & 1 != 0, w.next::<u8>() & 1 != 0];
    let modes = w
        .list(|w| (address(w.user()), w.next()))
        .into_iter()
        .collect();
    let checks = w.list(|w| {
        let (user, kind, refused) = (address(w.user()), w.next::<u8>(), w.next::<u8>() != 0);
        let count = w.next::<i64>();
        let tokens = (count >= 0).then(|| (0..count).map(|_| w.next()).collect());
        let check = match kind {
            0 => AccountCheck::Healthy,
            1 => AccountCheck::Recovered,
            _ => AccountCheck::AtRisk { tokens, refused },
        };
        (user, check)
    });
    let paid = w
        .list(|w| (address(w.user()), w.next()))
        .into_iter()
        .collect();
    let mut refused: BTreeSet<_> = w.list(Words::user).into_iter().map(address).collect();
    let mut total = LiquidationCounts {
        perps: outcomes([w.next(), w.next(), w.next(), w.next(), w.next()]),
        ..Default::default()
    };
    let mut last_partial: BTreeMap<_, i128> = w
        .list(|w| (address(w.user()), NOW - w.next::<i128>()))
        .into_iter()
        .collect();
    let before = last_partial.clone();
    let fills = w.list(Words::next);
    assert!(w.0.next().is_none(), "words left over");

    let mut host = Host {
        modes,
        checks: checks.into_iter().collect(),
        paid,
        fills,
        orders: Vec::new(),
        checked: Vec::new(),
    };
    let (mut borrow_lend, mut by_account, mut diags) = (true, BTreeMap::new(), Vec::new());
    let result = market_liquidations(
        &mut case.ch,
        // The two switches are in the order of the target's bytes, +0x7b8 for mode 4 first.
        &MarketInput {
            accounts: &accounts,
            allowed_liquidators: &allowed_liquidators,
            cooldown,
            testnet,
            unchecked: [unchecked[1], unchecked[0]],
            quote_token,
            quote_reserve,
            now: NOW,
        },
        &mut MarketState {
            last_partial: &mut last_partial,
            borrow_lend: &mut borrow_lend,
            refused: &mut refused,
            total: &mut total,
            by_account: &mut by_account,
        },
        &mut host,
        &mut diags,
    );
    let candidates = match result {
        Ok(candidates) => candidates,
        Err(MarketStop::State(fault)) => return format!("panic {}", location(&fault)),
        Err(MarketStop::Notional) => return "panic notional".into(),
    };
    let mut out = String::new();
    push(&mut out, format_args!("orders {}", host.orders.len()));
    for o in &host.orders {
        push(
            &mut out,
            format_args!(
                "{} {} {} {} {}",
                o.user[0],
                o.asset,
                o.szi,
                u8::from(o.sells()),
                o.size()
            ),
        );
    }
    push(&mut out, format_args!("checks {}", host.checked.len()));
    host.checked
        .iter()
        .for_each(|(user, with)| push(&mut out, format_args!("{} {}", user[0], u8::from(*with))));
    push_users(&mut out, "candidates", candidates.iter());
    let changed: Vec<_> = last_partial
        .iter()
        .filter(|(user, at)| before.get(*user) != Some(at))
        .map(|(user, _)| user)
        .collect();
    push_users(&mut out, "partly", changed.into_iter());
    push(&mut out, "counts");
    push_outcomes(&mut out, &total.perps);
    push(&mut out, format_args!("by-account {}", by_account.len()));
    for (user, counts) in &by_account {
        push(&mut out, user[0]);
        push_outcomes(&mut out, &counts.perps);
    }
    push(&mut out, format_args!("enabled {}", u8::from(borrow_lend)));
    push_users(&mut out, "refused", refused.iter());
    push(&mut out, "ok 0");
    push_state(&mut out, &case, !diags.is_empty());
    out
}

#[test]
fn every_interpreted_step_is_reproduced() {
    let mut differing = Vec::new();
    for line in VECTORS.lines() {
        let [name, input, expected] = line.split('|').collect::<Vec<_>>()[..] else {
            panic!("three parts: {line}")
        };
        let got = outcome(input);
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    let count = VECTORS.lines().count();
    assert!(count > 400, "{count}");
    let shown: Vec<_> = differing.iter().take(6).map(String::as_str).collect();
    assert!(
        differing.is_empty(),
        "{} of {count} differ:\n{}",
        differing.len(),
        shown.join("\n")
    );
}
