//! Incoming quantity after final spot admission on node #115.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{Px, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    spot_book_entry::SpotBookOrder,
    spot_remainder::{SpotDisposition, SpotRemainder},
    trading::OrderError,
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let [side,lots,remaining,traded,fills,rest,count,price,tracked,decimals,total,held,oid]:[u64;13]=line.unwrap()
            .split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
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
                wei_decimals: decimals as u8,
            },
        ];
        ex.spot_orders.quote_halted.insert(Token(0), false);
        if tracked != 0 {
            ex.spot_orders.quote_halted.insert(Token(1), false);
        }
        let user = std::array::from_fn(|i| i as u8);
        ex.open_orders.counts.insert(user, count);
        let mut accounts = AccountState::default();
        let b = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(side as usize)
            .or_default();
        b.total = total;
        b.hold = held;
        let pending = SpotBookOrder {
            asset,
            priority: 0,
            market: false,
            order: InsertOrderRequest {
                oid,
                user,
                side: Side::from_raw_byte(side as u8),
                limit_px: Px(price),
                sz: Sz(lots),
                tif: if rest == 1 { Tif::Gtc } else { Tif::Ioc },
                reduce_only: false,
                timestamp: 60000,
                cloid: None,
            },
        };
        let mut sink = RecordingOverflowSink::default();
        let after = SpotRemainder {
            remaining: Sz(remaining),
            traded: Sz(traded),
            has_fills: fills != 0,
            rest: rest != 0,
        };
        let risk = if after.rest
            && count < 1000
            && ex
                .spot_price_allowed(asset, pending.order.side, pending.order.limit_px)
                .unwrap()
        {
            [remaining, lots, price]
        } else {
            [0; 3]
        };
        let out = ex.finish_spot_remainder(&pending, after, &mut accounts, &mut sink);
        let cell = &accounts.rewards.spot.user_states[&user][&(side as usize)];
        assert_eq!(cell.total, total);
        let mut row = risk.to_vec();
        row.extend([
            cell.hold,
            ex.open_orders.counts[&user],
            sink.events.len() as u64,
        ]);
        match out {
            Ok(SpotDisposition::Resting(change)) => {
                let book = &ex.spot_orders.books[&asset];
                let order = book.get_order(oid).unwrap();
                assert_eq!(change.route.record_width(), 712);
                row.extend([
                    0,
                    order.oid,
                    fills,
                    1,
                    book.total_sz().0,
                    order.sz.0,
                    order.orig_sz.0,
                    0,
                    0,
                    0,
                    change.prefix[0].unwrap() as u64,
                    0,
                ]);
            }
            Ok(SpotDisposition::Closed { unfilled }) => {
                row.extend([0, oid, fills, 0, 0, 0, 0, unfilled.0, lots, oid, 3, 1]);
            }
            Err(OrderError::Market {
                external: 10000,
                reason,
            }) => row.push(reason),
            Err(e) => panic!("{e:?}"),
        }
        println!(
            "{}",
            row.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
    }
}
