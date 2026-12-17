//! Spot sweep projection from reconstructed Rust on #115.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    perp_sweep::SweepContext,
    spot_book_entry::SpotBookOrder,
    trading::{OrderContext, OrderError},
};
use std::io::{self, BufRead};

fn main() {
    let users = [[1; 20], [2; 20]];
    for line in io::stdin().lock().lines() {
        let input: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [index, depth, start, step, limit, lots, capacity, own]: [u64; 8] =
            input[..8].try_into().unwrap();
        let sizes = &input[8..14];
        let [tracked, immediate, _layout, rates]: [u64; 4] = input[14..].try_into().unwrap();
        let mut ex = Exchange::new();
        let asset = SpotAsset(0);
        ex.spot_meta.universe = vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }];
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 8,
                wei_decimals: 8,
            },
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: 3,
            },
        ];
        ex.spot_orders.quote_halted.insert(Token(0), false);
        if tracked != 0 {
            ex.spot_orders.quote_halted.insert(Token(1), false);
        }
        let mut accounts = AccountState::default();
        if rates != 0 {
            accounts.sub_accounts.default_rates = [0., 0., 0.00045, 0.0001];
        }
        let i = index as usize;
        let side = Side::from_raw_byte(index as u8);
        for (j, user) in users.iter().enumerate() {
            let row = accounts.rewards.spot.user_states.entry(*user).or_default();
            for t in 0..=1 {
                let b = row.entry(t).or_default();
                if j == t {
                    (b.total, b.hold) = if j == i {
                        (capacity + 17, 17)
                    } else if j == 0 {
                        (100_000_000_000_000, 10_000_000_000_000)
                    } else {
                        (1_000_000_000_000, 100_000_000_000)
                    };
                }
            }
        }
        let now = ExchangeTime::from_words([0xf6401a, 239, 415]).unwrap();
        let context = OrderContext {
            user: users[i],
            markets: Default::default(),
            band: 0.,
            now,
            activation_time: now,
            activation_counter: 0,
            account_mode: 0,
            counter: 0,
            base_counter: 0,
        };
        let pending = SpotBookOrder {
            asset,
            priority: 0,
            market: false,
            order: InsertOrderRequest {
                oid: 99,
                user: users[i],
                side,
                limit_px: Px(limit),
                sz: Sz(lots),
                tif: if immediate == 1 { Tif::Ioc } else { Tif::Gtc },
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            },
        };
        let book = ex.spot_orders.book_mut(asset);
        let mut sink = NoopOverflowSink;
        for k in 0..2 * depth {
            let diff = step * (k / 2);
            let order = InsertOrderRequest {
                oid: 81 - k,
                user: users[if own >> k & 1 == 1 { i } else { 1 - i }],
                side: side.opposite(),
                limit_px: Px(if i == 0 { start + diff } else { start - diff }),
                sz: Sz(sizes[k as usize]),
                tif: Tif::Gtc,
                ..pending.order.clone()
            };
            book.append_resting(&order, order.sz, None, &mut sink)
                .unwrap();
        }
        let mut row = Vec::new();
        match ex.sweep_spot_levels(
            &pending,
            SweepContext {
                order: &context,
                accounts: &mut accounts,
                mode: 1,
                maker_builders: &Default::default(),
                taker_builder: None,
            },
            &mut sink,
        ) {
            Ok(sweep) => {
                let progress = sweep.progress;
                let book = &ex.spot_orders.books[&asset];
                row.extend([
                    0,
                    sweep.rest as u64,
                    progress.remaining.0,
                    progress.traded.0,
                    book.last_trade_px().map_or(0, |p| p.0),
                    book.total_sz().0,
                ]);
                row.extend((0..2 * depth).map(|k| book.get_order(81 - k).unwrap().sz.0));
                row.extend(book.l2_levels(side.opposite(), 3).iter().map(|l| l.sz.0));
                assert_eq!(progress.changes.len(), sweep.fills.len());
                row.push(sweep.fills.len() as u64);
                for fill in sweep.fills {
                    let [base, quote] = fill.sides[i].before;
                    row.extend([
                        fill.sides[1 - i].oid,
                        fill.price,
                        fill.placement.lots,
                        base,
                        quote,
                    ]);
                }
                for entries in [&progress.statuses, &progress.cancellations] {
                    row.push(entries.len() as u64);
                    for entry in entries {
                        row.extend([entry.oid, entry.code as u64]);
                    }
                }
                let ids = progress
                    .removals
                    .get(&users[i])
                    .map_or(&[][..], Vec::as_slice);
                row.push(ids.len() as u64);
                row.extend(ids);
            }
            Err(OrderError::Market {
                external: 10000,
                reason,
            }) => row.push(reason),
            Err(e) => panic!("{e:?}"),
        }
        let balances = &accounts.rewards.spot;
        for user in users {
            for t in 0..=1 {
                let cell = &balances.user_states[&user][&t];
                row.extend([cell.total, cell.hold]);
            }
        }
        row.extend((0..=1).map(|t| {
            balances
                .token_fees_collected
                .get(&t)
                .copied()
                .unwrap_or_default()
        }));
        println!(
            "{}",
            row.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
    }
}
