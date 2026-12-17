//! RE-010. Spot insertion results and status sequence on node #115.
use exchange::{
    action_dispatch::{accounts::AccountState, schedule_cancel::Volume},
    action_dispatch::{
        aliases::{AliasTable, Overrides},
        outcome::Outcome,
        selection::Admission,
    },
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::PlacementRequest,
    spot_book_replies::{SpotBookContext, SpotBookReason},
    spot_fill_events::SpotExecutionEvent::{Book, Collection},
    spot_orders::SpotOrder,
    spot_placement_events::SpotBookEvent::*,
    spot_pretrade::SpotPretrade,
    trading::OrderContext,
    trading::{OrderError, PreparedType},
};
use std::io::{self, BufRead};
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [side, tif, price, lots, bid, ask, priority, alo, reduce, sz, wei, quote, total, tag, halted, index, client, now, nanos, counter, _tree, count, perp, spot, privileged, tracked, alternate, held, missing, asset, flag, remap] =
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
        let initial = Default::default();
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
        let context = OrderContext {
            user,
            now,
            activation_time: now,
            activation_counter: 0,
            account_mode: 0,
            counter: 0,
            base_counter: 0,
            markets: Default::default(),
            band: 0.25,
        };
        let mut consumed = 0;
        let mut events = Vec::new();
        let reply = ex.execute_spot_book(
            &request,
            &mut gate,
            SpotBookContext {
                order: &context,
                mode: 1,
                priority_alo: alo != 0,
                flag: flag != 0,
                maker_builders: &mut Default::default(),
            },
            &mut NoopOverflowSink,
            |ex, gate, result| {
                consumed += 1;
                events = result.events;
                if remap != 0 {
                    ex.spot_orders.token_outcomes.insert(Token(1), 41);
                    gate.accounts.outcomes.outcomes.insert(
                        41,
                        Outcome {
                            tokens: if remap == 1 { [1, 3] } else { [3, 1] },
                            ..Default::default()
                        },
                    );
                }
            },
            |_, _, _| panic!("ordinary"),
        );
        print!(
            "{consumed} {} {} {}",
            ex.next_order_id,
            ex.open_orders.counts[&user],
            events.len()
        );
        let mut status = None;
        for event in &events {
            let tag = match event {
                Book(Level(_)) => 2,
                Book(Status(row)) => {
                    status = Some(row);
                    3
                }
                Book(StatusEnd) => 3,
                Collection { .. } => 10,
                _ => panic!("unexpected fill"),
            };
            print!(" {tag}");
        }
        let status = status.unwrap();
        print!(" {} {}", status.code, status.order.oid);
        match reply {
            Ok(SpotPretrade::Executed(placement)) => {
                assert!(placement.fills.is_empty());
                print!(
                    " {} {} {} {}",
                    0x1a2,
                    placement.oid,
                    placement
                        .client_id
                        .map_or_else(|| "-".to_string(), |id| hex(&id)),
                    u8::from(placement.check_resting_priority)
                );
            }
            Err(
                error @ OrderError::SpotBook {
                    external, reason, ..
                },
            ) => {
                print!(" {} {external}", error.status().unwrap());
                match reason {
                    SpotBookReason::Market(code) => print!(" {code}"),
                    SpotBookReason::PostOnlyCross { bid_bits, ask_bits } => {
                        print!(" {} {bid_bits} {ask_bits}", (1u64 << 63) + 6)
                    }
                    SpotBookReason::MinimumNotional { quote, limit_bits } => {
                        assert_eq!(quote, Token(0));
                        print!(" 4 {} {limit_bits}", hex(b"USDC"));
                    }
                }
            }
            other => panic!("{other:?}"),
        }
        println!();
    }
}
