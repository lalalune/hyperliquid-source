//! RE-010. Routing at 0x22e7ad0 in the three node #115 layouts.
use exchange::{
    action_dispatch::{
        account_preparation::{borrow_lend::Settings, Blp, Ledgers},
        account_windows::Limits,
        accounts::AccountState,
        aliases::{AliasTable, Overrides},
        selection::{Admission, DispatchError, HandlerContext},
    },
    assets::{OverflowKind, OverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Token},
    orchestrator::Exchange,
    placement::PlacementRequest,
    spot_borrow::{BorrowHealth, BorrowTerms, SpotBorrowRisk},
    spot_orders::SpotOrder,
    spot_routing::{SpotRoute, SpotRouting},
    trading::{OrderError, PreparedType},
    Address,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::{self, BufRead},
};

struct Reserves(BTreeMap<usize, u64>);
impl Blp for Reserves {
    fn tokens(&self) -> &BTreeMap<usize, u64> {
        &self.0
    }
    fn balances(&self, _: Address, _: usize) -> Option<[u64; 2]> {
        unreachable!()
    }
    fn adjust(&mut self, _: &mut AccountState, _: Address, _: usize, _: u8) {
        unreachable!()
    }
}
struct Risk<'a> {
    trace: &'a RefCell<String>,
    health: BorrowHealth,
    amount: u64,
    fail: u64,
    terms: Result<Option<BorrowTerms>, u8>,
    quote: u64,
}
impl SpotBorrowRisk for Risk<'_> {
    fn health(&mut self, _: Address) -> Result<BorrowHealth, u8> {
        self.trace.borrow_mut().push('h');
        if self.fail == 1 {
            Err(17)
        } else {
            Ok(self.health)
        }
    }
    fn amount(&mut self, _: Address, base: Token) -> Result<u64, u8> {
        assert_eq!(base, Token(1));
        self.trace.borrow_mut().push('a');
        if self.fail == 2 {
            Err(19)
        } else {
            self.trace.borrow_mut().push('s');
            Ok(self.amount)
        }
    }
    fn terms(
        &mut self,
        _: Address,
        asset: SpotAsset,
        base: Token,
        quote: Token,
    ) -> Result<Option<BorrowTerms>, u8> {
        assert_eq!((asset.0, base.0, quote.0), (0, 1, self.quote));
        self.trace.borrow_mut().push('t');
        self.terms
    }
}
struct Sink<'a>(&'a RefCell<String>);
impl OverflowSink for Sink<'_> {
    fn report(&mut self, kind: OverflowKind) {
        assert!(matches!(
            kind,
            OverflowKind::UnsignedAdd | OverflowKind::UnsignedSub
        ));
        self.0.borrow_mut().push('!');
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [enabled, block, sized, ask, reduce, limit, tif, client, reserves, mode, bypass, fail, exposure, _lower, middle, upper, _settings, amount, total, hold, decimals, lots, price, tag, cap, floor, ceiling, needed, quote, scale, rate, operation, restricted, user_zero, absent] =
            std::array::from_fn(|_| input.next().unwrap());
        assert_eq!(input.next(), None);
        let user = if user_zero != 0 {
            [0; 20]
        } else {
            std::array::from_fn(|i| i as u8)
        };
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = [0, decimals, scale]
            .map(|v| SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: v as u8,
            })
            .into();
        ex.spot_meta.universe = vec![SpotPairMeta {
            base: Token(1),
            quote: Token(quote),
        }];
        ex.token_prices.insert(Token(quote), rate);
        let mut accounts = AccountState::default();
        let balance = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(1)
            .or_default();
        balance.total = total;
        balance.hold = hold;
        let mut table = Reserves(BTreeMap::new());
        if reserves & 1 != 0 {
            table.0.insert(1, 0);
        }
        if reserves & 2 != 0 {
            table.0.insert(quote as usize, 0);
        }
        let mut book = Ledgers {
            blp: Some(&mut table),
            ..Default::default()
        };
        let mut handler = HandlerContext {
            borrow_lend: Some(Settings {
                enabled: enabled != 0,
                block_borrow_and_withdraw: block != 0,
                block_borrow: false,
                require_supply_liquidity: false,
                limits: Limits {
                    periods_ms: [1, 1],
                    maxima: [0, 0],
                },
            }),
            flag_7b8: bypass != 0,
            transfer_classes: [(user, mode as u8)].into(),
            ..Default::default()
        };
        let trace = RefCell::new(String::from("-c"));
        let mut risk = Risk {
            trace: &trace,
            health: BorrowHealth {
                exposure,
                limit_20: middle,
                limit_28: upper,
            },
            amount,
            fail,
            quote,
            terms: match tag {
                3 => Err(21),
                2 => Ok(None),
                _ => Ok(Some(BorrowTerms {
                    lot_bound: (tag == 1).then_some(cap),
                    floor,
                    ceiling,
                    required: needed,
                })),
            },
        };
        let order = SpotOrder {
            asset: SpotAsset(0),
            side: Side::from_raw_byte(ask as u8),
            price,
            lots: if sized == 0 { 0 } else { lots },
            reduce_only: reduce != 0,
            client_id: (client != 0).then(|| std::array::from_fn(|j| 16 + j as u8)),
            order_type: if limit != 0 {
                PreparedType::Limit(tif as u8)
            } else {
                PreparedType::Trigger {
                    market: false,
                    kind: 0,
                    price,
                }
            },
        };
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
        let request = PlacementRequest {
            index: 0,
            user,
            order: &order,
            builder: None,
            bid: 0,
        };
        let mut observed = String::new();
        let mut diag = String::from("0");
        let result = ex.route_spot_order(
            &request,
            &mut gate,
            SpotRouting {
                handler: &mut handler,
                book: &mut book,
                risk: &mut risk,
                sink: &mut Sink(&trace),
                extra_present: absent == 0,
            },
            |_, _, _, _, row, route| {
                assert_eq!(row.user, user);
                let order = row.order;
                let PreparedType::Limit(tif) = order.order_type else {
                    panic!()
                };
                let client = order.client_id.map_or_else(
                    || "-".to_owned(),
                    |v| v.iter().map(|b| format!("{b:02x}")).collect(),
                );
                let (adjusted, extra) = match route {
                    SpotRoute::Ordinary { flag } => (0, u8::from(flag).to_string()),
                    SpotRoute::Adjusted {
                        base,
                        quote,
                        required,
                    } => (1, format!("{} {} {required}", base.0, quote.0)),
                };
                observed = format!(
                    "{adjusted} {} {} {tif} {client} {extra}",
                    order.lots, order.price
                );
                match operation {
                    0x1a2 => Ok(()),
                    0xf1 => Err(OrderError::AccountState(DispatchError::BorrowLend(29))),
                    _ => Err(OrderError::Status(operation as u16)),
                }
            },
            |gate, handler, code| {
                diag = format!(
                    "1 {code} {} {}",
                    u8::from(handler.borrow_lend.unwrap().enabled),
                    u8::from(gate.is_restricted(&user))
                );
            },
        );
        let status = result.map_or_else(|e| e.status().unwrap(), |_| 0x1a2);
        let cause = match result {
            Err(OrderError::AccountState(DispatchError::BorrowLend(c))) => c,
            _ => 0,
        };
        assert_eq!(
            gate.accounts.added_restrictions.contains(&user),
            cause == 12 && restricted == 0
        );
        println!(
            "{} {observed} {status} {cause} {} {} {diag}",
            trace.into_inner(),
            u8::from(handler.borrow_lend.unwrap().enabled),
            u8::from(gate.is_restricted(&user))
        );
    }
}
