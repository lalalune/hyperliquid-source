//! RE-010. Adjusted spot settlement, three layouts of node #115.
use exchange::{
    action_dispatch::{
        account_preparation::{borrow_lend::Plan, Blp, Ledgers},
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        selection::{Admission, DispatchError},
    },
    assets::{OverflowKind, OverflowSink, Side, SpotAsset, Token},
    orchestrator::Exchange,
    placement::PlacementRequest,
    spot_adjusted::{SpotHealth, SpotRatio, SpotSettlement},
    spot_orders::SpotOrder,
    spot_routing::SpotRoute,
    trading::{OrderError, PreparedType},
    Address,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::{self, BufRead},
};

struct Tokens<'a> {
    keys: BTreeMap<usize, u64>,
    skip: u64,
    trace: &'a RefCell<String>,
}
impl Blp for Tokens<'_> {
    fn tokens(&self) -> &BTreeMap<usize, u64> {
        &self.keys
    }
    fn balances(&self, _: Address, token: usize) -> Option<[u64; 2]> {
        Some([(self.skip >> token) & 1, 0])
    }
    fn adjust(&mut self, _: &mut AccountState, _: Address, token: usize, mode: u8) {
        self.trace
            .borrow_mut()
            .push_str(&format!(".{token}.{mode}"));
    }
}

struct Risk<'a> {
    trace: &'a RefCell<String>,
    ratios: std::array::IntoIter<Result<SpotRatio, u8>, 2>,
    health: std::array::IntoIter<Result<SpotHealth, u8>, 2>,
    required: u64,
    plan: Result<Option<Plan<u64>>, u8>,
}
impl OverflowSink for Risk<'_> {
    fn report(&mut self, kind: OverflowKind) {
        assert_eq!(kind, OverflowKind::SignedAdd);
        self.trace.borrow_mut().push('!');
    }
}
impl SpotSettlement<Ledgers<'_>> for Risk<'_> {
    type Update = u64;
    fn ratio(&mut self, _: &AccountState, _: &Ledgers<'_>, _: Address) -> Result<SpotRatio, u8> {
        self.trace.borrow_mut().push('r');
        self.ratios.next().unwrap()
    }
    fn health(&mut self, _: &AccountState, _: &Ledgers<'_>, _: Address) -> Result<SpotHealth, u8> {
        self.trace.borrow_mut().push('h');
        self.health.next().unwrap()
    }
    fn withdraw(
        &mut self,
        _: &AccountState,
        _: &Ledgers<'_>,
        _: Address,
        base: Token,
        required: u64,
    ) -> Result<Option<Plan<u64>>, u8> {
        assert_eq!((base, required), (Token(1), self.required));
        self.trace.borrow_mut().push('w');
        std::mem::replace(&mut self.plan, Err(99))
    }
    fn apply(
        &mut self,
        _: &mut AccountState,
        _: &mut Ledgers<'_>,
        _: Address,
        base: Token,
        plan: Plan<u64>,
    ) {
        assert_eq!((base, plan.amount), (Token(1), self.required));
        assert!(plan.update < 2 && !plan.check_spot);
        self.trace.borrow_mut().push('a');
    }
    fn ratio_decreased(&mut self, _: &AccountState, _: Address) {
        self.trace.borrow_mut().push('l');
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [key, quote, required, plan, actual, check, status, failure, before, limit, after, new_limit, extra, pre_denom, pre_numer, post_denom, post_numer, skip, restricted, moves] =
            std::array::from_fn(|_| input.next().unwrap());
        assert_eq!(input.next(), None);
        let user = match key {
            0 => std::array::from_fn(|i| i as u8),
            1 => [0xbb; 20],
            _ => [0; 20],
        };
        let mut ex = Exchange::new();
        let mut accounts = AccountState::default();
        accounts.windows.moves = moves;
        accounts.windows.users.entry(user).or_default().moves = moves;
        let initial = if restricted == 1 {
            [user].into()
        } else {
            Default::default()
        };
        let mut gate = Admission {
            overrides: Overrides::Tree(&Default::default()),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            restricted: &initial,
            selector: &Default::default(),
            state: &mut Default::default(),
            accounts: &mut accounts,
        };
        let trace = RefCell::new(String::from("-"));
        let mut tokens = Tokens {
            keys: [(1, 0), (quote as usize, 0)].into(),
            skip,
            trace: &trace,
        };
        let mut book = Ledgers {
            blp: Some(&mut tokens),
            ..Default::default()
        };
        let mut risk = Risk {
            trace: &trace,
            required,
            ratios: [
                if failure == 1 {
                    Err(3)
                } else {
                    Ok(SpotRatio {
                        numerator: pre_numer,
                        denominator: pre_denom,
                    })
                },
                if failure == 3 {
                    Err(7)
                } else {
                    Ok(SpotRatio {
                        numerator: post_numer,
                        denominator: post_denom,
                    })
                },
            ]
            .into_iter(),
            health: [
                if failure == 2 {
                    Err(5)
                } else {
                    Ok(SpotHealth {
                        exposure: before,
                        limit,
                        extra,
                    })
                },
                if failure == 4 {
                    Err(11)
                } else {
                    Ok(SpotHealth {
                        exposure: after,
                        limit: new_limit,
                        extra,
                    })
                },
            ]
            .into_iter(),
            plan: match plan {
                3 => Err(6),
                2 => Ok(None),
                _ => Ok(Some(Plan {
                    amount: actual,
                    check_spot: check != 0,
                    update: plan,
                })),
            },
        };
        let order = SpotOrder {
            asset: SpotAsset(0),
            side: Side::Ask,
            price: 10_000_001,
            lots: 50,
            reduce_only: false,
            client_id: Some(std::array::from_fn(|i| 16 + i as u8)),
            order_type: PreparedType::Limit(1),
        };
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: 0,
        };
        let route = SpotRoute::Adjusted {
            base: Token(1),
            quote: Token(quote),
            required,
        };
        let result = ex.settle_spot_order(
            &request,
            &mut gate,
            &mut book,
            route,
            &mut risk,
            |_, _, _, row, flag| {
                assert_eq!((row.user, row.order, flag), (user, &order, false));
                trace.borrow_mut().push('m');
                match status {
                    0x1a2 => Ok(0x8345u64),
                    0xf1 => Err(OrderError::AccountState(DispatchError::BorrowLend(13))),
                    0x1a3 => Err(OrderError::SpotSettlement(13)),
                    _ => Err(OrderError::Status(status as u16)),
                }
            },
        );
        let word = result.map_or_else(|e| e.status().unwrap(), |_| 0x1a2);
        let code = match result {
            Err(
                OrderError::AccountState(DispatchError::BorrowLend(c))
                | OrderError::SpotSettlement(c),
            ) => c,
            _ => 0,
        };
        println!(
            "{} {word} {code} {} {} {} {}",
            trace.borrow(),
            result.unwrap_or_default(),
            u8::from(gate.is_restricted(&user)),
            gate.accounts.windows.moves,
            gate.accounts.windows.users[&user].moves
        );
    }
}
