//! RE-010. Spot crossing and resting reservation on node #115.
use exchange::{
    action_dispatch::{accounts::AccountState, schedule_cancel::Volume},
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::PlacementRequest,
    spot_orders::SpotOrder,
    spot_rest_risk::SpotMatchEntry,
    trading::{OrderError, PreparedType},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [side, tif, price, lots, bid, ask, priority, alo, reduce, sz, wei, quote, total, tag, _halted, _index, client, now, nanos, counter, _tree, count, perp, spot, privileged, tracked, alternate, held, missing] =
            std::array::from_fn(|_| values.next().unwrap());
        assert_eq!(values.next(), None);
        let user = if privileged != 0 {
            exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0]
        } else {
            [tag as u8; 20]
        };
        let now = ExchangeTime::from_words([0xf6401a, now as u32, nanos as u32]).unwrap();
        let asset = SpotAsset(0);
        let mut ex = Exchange::new();
        ex.next_order_id = counter;
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: quote as u8,
                wei_decimals: quote as u8,
            },
            SpotTokenMeta {
                sz_decimals: sz as u8,
                wei_decimals: wei as u8,
            },
        ];
        ex.spot_meta.universe = vec![SpotPairMeta {
            base: Token(1),
            quote: Token(0),
        }];
        let mut accounts = AccountState::default();
        let volume = |scaled| Volume { scaled, raw: 0 };
        ex.open_orders.counts.insert(user, count);
        ex.open_orders.volumes.perpetual = vec![[(user, volume(perp))].into()];
        ex.open_orders.volumes.spot.insert(user, volume(spot));
        let quote = Token(alternate * 2);
        if alternate != 0 {
            ex.spot_meta.tokens.push(ex.spot_meta.tokens[0]);
            ex.spot_meta.universe[0].quote = quote;
        }
        let spend = if side == 1 { Token(1) } else { quote };
        if missing != 1 {
            let balances = accounts.rewards.spot.user_states.entry(user).or_default();
            if missing == 0 {
                for t in [Token(1), quote] {
                    let b = balances.entry(t.0 as usize).or_default();
                    b.total = total;
                    b.hold = held;
                }
            }
        }
        ex.spot_orders.quote_halted.insert(quote, false);
        if tracked != 0 {
            ex.spot_orders.quote_halted.insert(Token(1), tracked == 2);
        }
        let book = ex.spot_orders.book_mut(asset);
        for (i, px) in [bid, ask].into_iter().enumerate() {
            if px == 0 {
                continue;
            }
            let resting = InsertOrderRequest {
                oid: 10 + i as u64,
                user: [10 + i as u8; 20],
                side: Side::from_raw_byte(i as u8),
                limit_px: Px(px),
                sz: Sz(1),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: 0,
                cloid: None,
            };
            book.append_resting(&resting, Sz(1), None, &mut NoopOverflowSink)
                .unwrap();
        }
        let order = SpotOrder {
            asset,
            side: Side::from_raw_byte(side as u8),
            price,
            lots,
            order_type: PreparedType::Limit(tif as u8),
            reduce_only: reduce != 0,
            client_id: (client != 0).then(|| std::array::from_fn(|i| i as u8)),
        };
        let request = PlacementRequest {
            user,
            index: 0,
            order: &order,
            builder: None,
            bid: priority as u32,
        };
        let reply = ex.enter_spot_limit(&request, &mut accounts, now, alo != 0);
        let opposite = if side == 1 { bid } else { ask };
        let crosses = opposite != 0
            && if side == 1 {
                opposite >= price
            } else {
                opposite <= price
            };
        let (code, stage, at, oid) = match reply {
            Ok(SpotMatchEntry::Crossing { pending, price }) => (1, "p", price.0, pending.order.oid),
            Ok(SpotMatchEntry::Reserved {
                pending,
                token,
                amount,
            }) => {
                assert_eq!(token, spend);
                assert_eq!(
                    amount.0,
                    lots * if side == 1 {
                        10u64.pow((wei - sz) as u32)
                    } else {
                        price
                    }
                );
                (2, "cpr", price, pending.order.oid)
            }
            Err(OrderError::Market { reason, .. }) => match reason - (1u64 << 63) {
                24 => (reason, "c", 0, counter),
                19 if crosses => (reason, "p", opposite, counter),
                19 => (reason, "cp", price, counter),
                18 => (reason, "cpr", price, counter),
                _ => panic!("early {reason}"),
            },
            Err(e) => panic!("{e:?}"),
        };
        let b = accounts
            .rewards
            .spot
            .user_states
            .get(&user)
            .and_then(|rows| rows.get(&(spend.0 as usize)));
        let (total, hold) = b.map_or((0, 0), |b| (b.total, b.hold));
        println!(
            "{code} {stage} {at} {oid} {} {total} {hold} {}",
            ex.next_order_id,
            u8::from(b.is_some())
        );
    }
}
