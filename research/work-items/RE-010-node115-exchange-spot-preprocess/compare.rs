//! Counter, timestamp and ordered spot cancellation calls on node #115.
use exchange::{
    action_dispatch::{accounts::AccountState, selection::HandlerContext},
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    spot_orders::SpotOrder,
    spot_preprocess::SpotPreprocess,
    trading::{OrderError, PreparedType},
};
use std::io::{self, BufRead};

fn main() {
    let user = std::array::from_fn(|i| i as u8);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [enabled, present, limit, tif, sized, side, qty, price, decimals, total, hold, mode, flags, kind, count, now, fail] =
            std::array::from_fn(|_| it.next().unwrap());
        let mut ex = Exchange::new();
        ex.spot_meta.universe = [(1, 0), (2, 0), (0, 2), (2, 1), (1, 2)]
            .map(|(base, quote)| SpotPairMeta {
                base: Token(base),
                quote: Token(quote),
            })
            .into();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: decimals as u8
            };
            3
        ];
        ex.spot_orders.cancel_on_shortfall = enabled != 0;
        ex.spot_orders.request_counts.insert(user, count);
        if kind != 0 {
            ex.spot_orders.quote_halted.insert(Token(side), kind == 2);
        }
        let n = it.next().unwrap() as usize;
        ex.spot_orders
            .token_pairs
            .insert(Token(side), it.by_ref().take(n).map(SpotAsset).collect());
        let mut accounts = AccountState::default();
        let balance = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(side as usize)
            .or_default();
        balance.total = total;
        balance.hold = hold;
        let handler = HandlerContext {
            transfer_classes: [(user, mode as u8)].into(),
            flag_7b8: flags & 1 != 0,
            flag_7b9: flags & 2 != 0,
            ..Default::default()
        };
        for i in 0..5 {
            let book = ex.spot_orders.book_mut(SpotAsset(i));
            for _ in 0..it.next().unwrap() {
                let [oid, ask, reduce, other] = std::array::from_fn(|_| it.next().unwrap());
                book.append_resting(
                    &InsertOrderRequest {
                        user: if other == 0 { user } else { [255; 20] },
                        oid,
                        side: Side::from_raw_byte(ask as u8),
                        limit_px: Px(100 + ask),
                        sz: Sz(10),
                        reduce_only: reduce != 0,
                        timestamp: 0,
                        cloid: None,
                        tif: Tif::Gtc,
                    },
                    Sz(10),
                    None,
                    &mut NoopOverflowSink,
                )
                .unwrap();
            }
        }
        assert_eq!(it.next(), None);
        let mut calls = Vec::new();
        let order = SpotOrder {
            lots: if sized == 1 { qty } else { 0 },
            price,
            side: Side::from_raw_byte(side as u8),
            reduce_only: false,
            asset: SpotAsset(0),
            client_id: None,
            order_type: if limit == 1 {
                PreparedType::Limit(tif as u8)
            } else {
                PreparedType::Trigger {
                    price: 0,
                    market: false,
                    kind: 0,
                }
            },
        };
        let now = ExchangeTime::from_words([0xf6401a, now as u32, 456]).unwrap();
        ex.preprocess_spot_order(
            &order,
            &mut accounts,
            SpotPreprocess {
                handler: &handler,
                user,
                now,
                present: present != 0,
            },
            |ex, _, call| {
                assert_eq!(call.user, user);
                assert_eq!(ex.spot_orders.request_times[&user], now);
                calls.push(format!(
                    "{}.{}.{}.{}",
                    call.asset.0, call.oid, call.code, ex.spot_orders.request_counts[&user]
                ));
                if calls.len() == fail as usize {
                    Err(OrderError::Status(0xc9))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        let time = ex.spot_orders.request_times.get(&user);
        let [date, seconds, nanos] = time.map_or([0; 3], |t| t.words());
        print!(
            "{} {} {} {}",
            u8::from(time.is_some()),
            ex.spot_orders.request_counts[&user],
            u64::from(date) | (u64::from(seconds) << 32),
            nanos
        );
        for call in calls {
            print!(" {call}");
        }
        println!();
    }
}
