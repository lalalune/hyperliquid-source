//! RE-010. Compare the read-only paired scan at the outcome lookup.
use exchange::{
    action_dispatch::{accounts::AccountState, outcome::Outcome},
    assets::{
        NoopOverflowSink, Px, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta,
        Sz, Token,
    },
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    spot_orders::SpotOrder,
    spot_paired_scan::SpotPairedScan::*,
    trading::PreparedType,
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [ask, price, lots, tif, asset, total, hold, decimals, missing, own, first, second] =
            std::array::from_fn(|_| it.next().unwrap());
        let mut ex = Exchange::new();
        let mut accounts = AccountState::default();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: decimals as u8
            };
            4
        ];
        ex.spot_meta.universe = [1, 3]
            .map(|i| SpotPairMeta {
                base: Token(i),
                quote: Token(0),
            })
            .into();
        accounts.outcomes.outcomes.insert(
            41,
            Outcome {
                tokens: [1, 3],
                ..Default::default()
            },
        );
        let base = 1 + asset * 2;
        for (i, k) in [1, 3].into_iter().enumerate() {
            if missing != 3 || k == base {
                ex.spot_orders
                    .token_outcomes
                    .insert(Token(k), 41 + u64::from(missing == 4 && k != base));
            }
            if missing != 5 || k != base {
                accounts
                    .outcomes
                    .token_spot_pairs
                    .insert(k as usize, vec![i]);
            }
        }
        let user = std::array::from_fn(|i| i as u8);
        let mut other = user;
        other[19] = 0xfe;
        if missing != 1 {
            let token = if (ask == 1) ^ (missing == 2) { base } else { 0 };
            let b = accounts
                .rewards
                .spot
                .user_states
                .entry(user)
                .or_default()
                .entry(token as usize)
                .or_default();
            b.total = total;
            b.hold = hold;
        }
        let books = [SpotAsset(asset ^ ask), SpotAsset(asset ^ ask ^ 1)];
        for (j, n) in [first, second].into_iter().enumerate() {
            let book = ex.spot_orders.book_mut(books[j]);
            for i in 0..n {
                let px = it.next().unwrap();
                for z in 0..2 {
                    let key = j as u64 * 8 + 2 * i + z;
                    let order = InsertOrderRequest {
                        oid: 100 - key,
                        user: if own >> key & 1 == 1 { user } else { other },
                        side: if j == 0 { Side::Ask } else { Side::Bid },
                        limit_px: Px(px),
                        sz: Sz(it.next().unwrap()),
                        tif: Tif::Gtc,
                        reduce_only: false,
                        timestamp: 0,
                        cloid: None,
                    };
                    book.append_resting(&order, order.sz, None, &mut NoopOverflowSink)
                        .unwrap();
                }
            }
        }
        assert_eq!(it.next(), None);
        let order = SpotOrder {
            lots,
            order_type: PreparedType::Limit(tif as u8),
            price,
            asset: SpotAsset(asset),
            side: Side::from_raw_byte(ask as u8),
            reduce_only: false,
            client_id: None,
        };
        let mut sink = RecordingOverflowSink::default();
        let (tag, price, lots, cancel) = match ex
            .scan_spot_pair(&order, books, user, &accounts, &mut sink)
            .unwrap()
        {
            Direct { cancel } => (1, 0, 0, cancel),
            Inverse {
                price,
                lots,
                cancel,
            } => (0, price.0, lots.0, cancel),
            PostOnlyCross => (2, 0, 0, vec![]),
            Failed(code) => (3, code as u64, 0, vec![]),
        };
        print!("{tag} {price} {lots} {}", sink.events.len());
        for (asset, oid) in cancel {
            print!(" {} {oid}", asset.0);
        }
        println!();
    }
}
