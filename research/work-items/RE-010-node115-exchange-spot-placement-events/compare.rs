//! RE-010. Spot insertion results and status sequence on node #115.
use exchange::{
    action_dispatch::{accounts::AccountState, schedule_cancel::Volume},
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::PlacementRequest,
    spot_orders::SpotOrder,
    spot_placement_events::{SpotBookEvent::*, SpotLimitProgress},
    spot_status::SpotDescription,
    trading::{OrderError, PreparedType},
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
        let mut values = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [side, tif, price, lots, bid, ask, priority, alo, reduce, sz, wei, quote, total, tag, halted, index, client, now, nanos, counter, _tree, count, perp, spot, privileged, tracked, alternate, held, missing, asset] =
            std::array::from_fn(|_| values.next().unwrap());
        assert_eq!(values.next(), None);
        let user = if privileged != 0 {
            exchange::fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0]
        } else {
            [tag as u8; 20]
        };
        let now = ExchangeTime::from_words([0xf6401a, now as u32, nanos as u32]).unwrap();
        let asset = SpotAsset(asset);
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
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0),
            };
            8
        ];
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
        ex.spot_orders.quote_halted.insert(quote, halted != 0);
        if index == 1 {
            ex.spot_orders.classified.insert(Token(1));
        }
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
        let SpotLimitProgress::Finished { reply, events } = ex
            .start_spot_limit(
                &request,
                &mut accounts,
                now,
                alo != 0,
                &mut NoopOverflowSink,
            )
            .unwrap()
        else {
            panic!("unexpected crossing")
        };
        let tag = match &reply {
            Ok(_) => 0,
            Err(OrderError::Market { reason, .. }) => *reason,
            Err(OrderError::MinimumNotional { quote, .. }) => {
                assert_eq!(*quote, Token(0));
                4
            }
            Err(OrderError::PostOnlyCross { .. }) => (1u64 << 63) + 6,
            Err(e) => panic!("{e:?}"),
        };
        let status = match events.as_slice() {
            [Level(record), Status(status), StatusEnd, EmptyCollection(id)] => {
                assert_eq!(*id, asset);
                assert_eq!(record.route.record_width(), 712);
                status
            }
            [Status(status), StatusEnd] => status,
            _ => panic!("status order"),
        };
        let inner = if tag == 0 {
            ex.next_order_id
        } else {
            status.order.oid
        };
        print!(
            "{tag} {inner} {} {} {}",
            ex.next_order_id,
            ex.open_orders.counts[&user],
            events.len()
        );
        for event in &events {
            print!(
                " {}",
                match event {
                    Level(_) => 2,
                    Status(_) | StatusEnd => 3,
                    EmptyCollection(_) => 10,
                }
            );
        }
        if let Ok(placement) = reply {
            assert!(placement.fills.is_empty());
            let id = placement
                .client_id
                .map_or_else(|| "-".to_owned(), |v| hex(&v));
            print!(
                " {} {} {id} {}",
                placement.oid,
                u8::from(placement.check_resting_priority),
                asset.0
            );
        }
        let stamp = status.time.words().map(u32::to_le_bytes).concat();
        print!(
            " {} {} {} {} {}",
            u8::from(tag == 0),
            (1u64 << 63) + 2,
            status.code,
            hex(&stamp),
            hex(&status.user)
        );
        project(&status.order);
        println!();
    }
}
