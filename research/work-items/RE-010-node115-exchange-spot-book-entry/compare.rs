//! RE-010. Spot insert replies and accepted IDs on node #115.
use exchange::{
    action_dispatch::{accounts::AccountState, outcome::Outcome},
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::PlacementRequest,
    spot_orders::SpotOrder,
    trading::{OrderError, PreparedType},
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [side, tif, price, lots, bid, ask, priority, alo, reduce, sz, wei, quote, total, tag, halted, index, client, now, nanos, counter, _tree] =
            std::array::from_fn(|_| values.next().unwrap());
        assert_eq!(values.next(), None);
        let user = [tag as u8; 20];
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
        accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(1)
            .or_default()
            .total = total;
        if halted != 2 {
            ex.spot_orders.quote_halted.insert(Token(0), halted != 0);
        }
        if index == 1 {
            ex.spot_orders.classified.insert(Token(1));
        }
        if index >= 2 {
            ex.spot_orders.token_outcomes.insert(Token(1), 41);
            if index == 2 {
                accounts.outcomes.outcomes.insert(
                    41,
                    Outcome {
                        tokens: [1, 3],
                        ..Default::default()
                    },
                );
            }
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
        let reply = ex.allocate_spot_limit(&request, &accounts, now, alo != 0);
        let words = match reply {
            Ok(row) => {
                assert_eq!(
                    (row.asset, row.priority, row.market),
                    (asset, priority as u32, tif >= 3)
                );
                let req = row.order;
                assert_eq!(
                    (req.user, req.side, req.limit_px, req.sz, req.cloid),
                    (user, order.side, Px(price), Sz(lots), order.client_id)
                );
                assert_eq!(
                    (req.tif.tag(), req.timestamp, req.reduce_only),
                    (tif as u8, now.unix_millis(), false)
                );
                format!("0 {}", req.oid)
            }
            Err(OrderError::Market { reason, .. }) => reason.to_string(),
            Err(OrderError::PostOnlyCross {
                bid_bits, ask_bits, ..
            }) => format!("{} {bid_bits} {ask_bits}", (1u64 << 63) + 6),
            Err(OrderError::MinimumNotional {
                quote, limit_bits, ..
            }) => {
                assert_eq!(quote, Token(0));
                format!("4 {limit_bits}")
            }
            Err(e) => panic!("{e:?}"),
        };
        let id = order.client_id.map_or_else(
            || "-".to_owned(),
            |v| v.iter().map(|b| format!("{b:02x}")).collect(),
        );
        println!(
            "{words} {} {} {} {} {priority} {tif} {id}",
            ex.next_order_id,
            now.unix_millis(),
            u8::from(tif >= 3),
            u8::from(priority != 0)
        );
    }
}
