//! RE-010. Project placement check status and arithmetic reports.
use exchange::{
    action_dispatch::{accounts::AccountState, outcome::Outcome},
    assets::{
        NoopOverflowSink, Px, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta,
        Sz, Token,
    },
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::{Placement, PlacementFill},
    spot_orders::SpotOrder,
    trading::PreparedType,
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [asset, lots, accepted, reverse, layout, _rotate] =
            std::array::from_fn(|_| it.next().unwrap());
        let mut ex = Exchange::new();
        let mut accounts = AccountState::default();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: 8
            };
            4
        ];
        ex.spot_meta.universe = [1, 3]
            .map(|i| SpotPairMeta {
                base: Token(i),
                quote: Token(0),
            })
            .into();
        let mut tokens = if reverse == 1 { [3, 1] } else { [1, 3] };
        if layout == 10 {
            tokens[1] = tokens[0];
        }
        if layout != 3 {
            accounts.outcomes.outcomes.insert(
                41,
                Outcome {
                    tokens,
                    ..Default::default()
                },
            );
        }
        for i in 0..2 {
            let token = 1 + 2 * i;
            if layout != 1 && !(layout == 5 && i != asset) && !(layout == 6 && i == asset) {
                let stale = (layout == 2 && i == asset) || (layout == 4 && i != asset);
                ex.spot_orders
                    .token_outcomes
                    .insert(Token(token), 41 + u64::from(stale));
            }
            accounts.outcomes.token_spot_pairs.insert(
                token as usize,
                if layout == 7 + i {
                    vec![0, 1]
                } else {
                    vec![(i ^ u64::from(layout == 9)) as usize]
                },
            );
            for side in [Side::Bid, Side::Ask] {
                let px = it.next().unwrap();
                if px == 0 {
                    continue;
                }
                let order = InsertOrderRequest {
                    oid: 10 + 2 * i + u64::from(side.as_u8()),
                    user: [1; 20],
                    side,
                    limit_px: Px(px),
                    sz: Sz(1),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 0,
                    cloid: None,
                };
                ex.spot_orders
                    .book_mut(SpotAsset(i))
                    .append_resting(&order, order.sz, None, &mut NoopOverflowSink)
                    .unwrap();
            }
        }
        let mut fills = Vec::new();
        while let Some(key) = it.next() {
            fills.push(PlacementFill {
                asset: SpotAsset(key),
                lots: it.next().unwrap(),
                notional: 31000,
                priority: [None; 2],
                second_side: false,
            });
        }
        let order = SpotOrder {
            asset: SpotAsset(asset),
            price: 7000000,
            lots,
            side: Side::Ask,
            order_type: PreparedType::Limit(1),
            reduce_only: false,
            client_id: None,
        };
        let reply = Placement {
            oid: 1,
            client_id: None,
            fills,
            check_resting_priority: false,
        };
        let mut sink = RecordingOverflowSink::default();
        let code = ex
            .spot_pair_reply_status(
                &order,
                (accepted == 1).then_some(&reply),
                &accounts,
                &mut sink,
            )
            .unwrap();
        println!("{code} {}", sink.events.len());
    }
}
