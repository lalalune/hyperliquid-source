//! Type-three spot records for the RE-010 #115 status comparison.
use exchange::{
    action_dispatch::{accounts::AccountState, outcome::Outcome},
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, OrderRecord},
    spot_removal::SpotRemoval,
    spot_status::{SpotDescription, SpotOrderKind::*, SpotOrderView},
};
use std::io::{self, BufRead};

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn project(row: &SpotDescription) {
    print!(
        " {} {} {} {} {} {} {} 0 {} {} 0 {} {} {} {} {} {}",
        hex(row.symbol.as_bytes()),
        hex(row.kind.trigger_label().as_bytes()),
        hex(row.kind.name().as_bytes()),
        row.price.to_bits(),
        row.remaining.to_bits(),
        row.oid,
        row.timestamp,
        row.original.to_bits(),
        row.side.as_u8(),
        u8::from(row.unspecified),
        u8::from(row.reduce_only),
        u8::from(row.client_id.is_some()),
        row.client_id.map_or_else(|| "-".to_owned(), |v| hex(&v)),
        row.tif.tag(),
        row.children.len()
    );
    for child in &row.children {
        project(child);
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [close, asset, outcome, outcome_id, size_decimals, price_decimals, side, tif, kind, reduce, unspecified, client, price, original, remaining, oid, stamp, code, n] =
            std::array::from_fn(|_| input.next().unwrap());
        let asset = SpotAsset(asset);
        let side = Side::from_raw_byte(side as u8);
        let tif = [
            Tif::Alo,
            Tif::Ioc,
            Tif::Gtc,
            Tif::FrontendMarket,
            Tif::LiquidationMarket,
        ][tif as usize];
        let kind = [
            Limit,
            Market,
            TakeProfitMarket,
            TakeProfitLimit,
            StopMarket,
            StopLimit,
            VaultClose,
            SpotDustConversion,
            BorrowLiquidation,
            TwapSlice,
            TrailingStopMarket,
        ][kind as usize];
        let unspecified = unspecified != 0;
        let user = std::array::from_fn(|j| j as u8);
        let cloid = (client != 0).then(|| std::array::from_fn(|j| 16 + j as u8));
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: (size_decimals + price_decimals) as u8,
            },
            SpotTokenMeta {
                sz_decimals: size_decimals as u8,
                wei_decimals: 0,
            },
        ];
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0)
            };
            6
        ];
        let mut accounts = AccountState::default();
        if outcome != 0 {
            ex.spot_orders.token_outcomes.insert(Token(1), outcome_id);
            accounts.outcomes.outcomes.insert(
                outcome_id,
                Outcome {
                    tokens: match outcome {
                        1 => [1, 2],
                        2 => [2, 1],
                        _ => [2, 2],
                    },
                    ..Default::default()
                },
            );
        }
        let order = OrderRecord {
            oid,
            user,
            side,
            limit_px: Px(price),
            sz: Sz(remaining),
            orig_sz: Sz(original),
            reduce_only: reduce != 0,
            timestamp: stamp,
            cloid,
            prev: None,
            next: None,
            parent_oid: None,
            peer_oid: None,
            child_oids: input.collect(),
        };
        assert_eq!(order.child_oids.len(), n as usize);
        if n != 0 {
            let book = ex.spot_orders.book_mut(asset);
            for i in 1..=3 {
                let mut owner = user;
                if i % 2 != 0 {
                    owner[19] = 0x99;
                }
                // The interpreter supplies independent occupied slots. No
                // client-ID lookup participates in description generation.
                if i == 3 && cloid.is_some() {
                    owner[18] = 0x99;
                }
                book.append_resting(
                    &InsertOrderRequest {
                        oid: i,
                        user: owner,
                        side,
                        limit_px: Px(price % (1 << 62) + i),
                        sz: Sz(original),
                        tif: Tif::Gtc,
                        reduce_only: reduce != 0,
                        timestamp: stamp + i,
                        cloid,
                    },
                    Sz(remaining.max(1)),
                    None,
                    &mut NoopOverflowSink,
                )
                .unwrap();
                if remaining == 0 {
                    book.reduce_resting_size(i, Sz(1), &mut NoopOverflowSink)
                        .unwrap();
                }
                if unspecified {
                    book.mark_size_unspecified(i).unwrap();
                }
            }
        }
        let time = ExchangeTime::from_words([0xf6401a, 345, 456]).unwrap();
        let result = if close != 0 {
            ex.spot_closure_status(
                &accounts,
                SpotOrderView {
                    asset,
                    order: &order,
                    tif,
                    unspecified,
                    kind,
                },
                time,
            )
            .unwrap()
        } else {
            Some(
                ex.spot_removal_status(
                    &accounts,
                    &SpotRemoval {
                        asset,
                        order,
                        tif,
                        unspecified,
                        time,
                        code: code as u8,
                    },
                    kind,
                )
                .unwrap(),
            )
        };
        if let Some(status) = result {
            let stamp = status.time.words().map(u32::to_le_bytes).concat();
            print!("3 {} {} {}", status.code, hex(&stamp), hex(&status.user));
            project(&status.order);
            println!();
        } else {
            println!("-");
        }
    }
}
