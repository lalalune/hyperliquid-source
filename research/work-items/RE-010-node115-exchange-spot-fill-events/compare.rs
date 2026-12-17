//! RE-010. Supplied spot insertion result through the deferred records.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{NoopOverflowSink, Px, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz, Token},
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    placement::{PlacementFill, PlacementRequest},
    spot_book_entry::SpotBookOrder,
    spot_fill::{SpotFill, SpotFillParticipant},
    spot_fill_events::SpotExecutionEvent::*,
    spot_fill_size::SpotMatchProgress,
    spot_orders::SpotOrder,
    spot_placement_events::SpotBookEvent::*,
    spot_remainder::{SpotDisposition, SpotExecution},
    spot_status::SpotDescription,
    spot_sweep::SpotSweep,
    trading::PreparedType,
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

fn client(id: Option<[u8; 16]>) -> String {
    id.map_or_else(|| "-".to_string(), |id| hex(&id))
}
fn payload(f: &SpotFill, p: &PlacementFill<SpotAsset>, event: bool) {
    for (person, fee) in f.sides.iter().zip(p.priority) {
        print!(
            " 1 {} {} {} {} {} {}",
            person.before[0],
            person.before[1],
            person.oid,
            hex(&person.user),
            client(person.client_id),
            fee.map_or_else(|| "-".to_string(), |x| x.to_string())
        );
    }
    let [left, right] = if event {
        [p.asset.0, f.price]
    } else {
        [f.price, p.asset.0]
    };
    print!(
        " {left} {right} {} {} 0 {} {}",
        p.lots,
        p.notional,
        hex(&f.time.words().map(u32::to_le_bytes).concat()),
        u8::from(p.second_side)
    );
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut values = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [side, tif, price, lots, _, _, priority, _, _, sz, wei, quote, _, tag, _, _, has_id, now, nanos, counter, _, _, _, _, _, _, _, _, _, asset, count, rest, cancelled, users, _] =
            std::array::from_fn(|_| values.next().unwrap());
        assert_eq!(values.next(), None);
        let user = [tag as u8; 20];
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
        let accounts = AccountState::default();
        let client_id = (has_id != 0).then(|| std::array::from_fn(|i| i as u8));
        let side = Side::from_raw_byte(side as u8);
        let order = SpotOrder {
            asset,
            side,
            price,
            lots,
            order_type: PreparedType::Limit(tif as u8),
            reduce_only: false,
            client_id,
        };
        let request = PlacementRequest {
            user,
            index: 0,
            order: &order,
            builder: None,
            bid: priority as u32,
        };
        let pending = SpotBookOrder {
            asset,
            priority: priority as u32,
            market: tif >= 3,
            order: InsertOrderRequest {
                user,
                oid: counter,
                side,
                limit_px: Px(price),
                sz: Sz(lots),
                timestamp: now.unix_millis(),
                reduce_only: false,
                cloid: client_id,
                tif: [
                    Tif::Alo,
                    Tif::Ioc,
                    Tif::Gtc,
                    Tif::FrontendMarket,
                    Tif::LiquidationMarket,
                ][tif as usize],
            },
        };
        let mut progress = SpotMatchProgress::default();
        if cancelled != 0 {
            for j in 0..users {
                progress.removals.insert(
                    [(tag + j) as u8; 20],
                    (0..cancelled + j).map(|i| 55 + 100 * j - i).collect(),
                );
            }
        }
        let mut fills = Vec::new();
        for i in 0..count {
            let is_taker = |j: usize| j == side.as_u8() as usize;
            let placement = PlacementFill {
                asset,
                lots: 10 + i,
                notional: (10 + i) * (price + i),
                second_side: side == Side::Ask,
                priority: std::array::from_fn(|j| {
                    (is_taker(j) && priority > 0).then_some(1000 + i)
                }),
            };
            let sides = std::array::from_fn(|j| SpotFillParticipant {
                user: if is_taker(j) {
                    user
                } else {
                    [20 + i as u8; 20]
                },
                oid: if is_taker(j) { counter } else { 700 - i },
                client_id: if is_taker(j) { client_id } else { None },
                builder: None,
                before: [500 + i + 10 * j as u64, 600 + i + 10 * j as u64],
            });
            fills.push(SpotFill {
                placement,
                sides,
                time: now,
                price: price + i,
                settlement: None,
            });
            progress.traded.0 += 10 + i;
        }
        let rest = rest != 0;
        progress.remaining = Sz(lots - progress.traded.0);
        let disposition = if rest {
            SpotDisposition::Resting(
                ex.append_spot_rest(&pending, progress.remaining, &mut NoopOverflowSink)
                    .unwrap(),
            )
        } else {
            SpotDisposition::Closed {
                unfilled: progress.remaining,
            }
        };
        let execution = SpotExecution {
            pending,
            sweep: SpotSweep {
                progress,
                fills,
                rest,
            },
            removals: vec![],
            disposition: Ok(disposition),
        };
        let result = ex
            .finish_spot_placement(&request, &accounts, now, Ok(execution))
            .unwrap();
        let reply = result.reply.unwrap();
        let events = &result.events[1..]; // book disposition is inside the supplied call
        print!(
            "0 0 {} {} {} {} {}",
            reply.fills.len(),
            reply.oid,
            client(reply.client_id),
            u8::from(reply.check_resting_priority),
            events.len()
        );
        for (f, p) in result.fills.iter().zip(&reply.fills) {
            payload(f, p, false);
        }
        let (trades, tail) = events.split_at(events.len() - 3);
        for event in trades {
            match event {
                Trade { fill, flags } => {
                    print!(" 6");
                    let f = &result.fills[*fill];
                    payload(f, &f.placement, true);
                    print!(" 1 {} {}", u8::from(flags[0]), u8::from(flags[1]));
                }
                Participant { fill, side, price } => {
                    print!(" 8");
                    let f = &result.fills[*fill];
                    payload(f, &f.placement, true);
                    print!(" {price} 0 0 {} 1", side.as_u8());
                }
                _ => panic!("trade order"),
            }
        }
        let [Book(Status(status)), Book(StatusEnd), Collection { asset, removals }] = tail else {
            panic!("tail")
        };
        print!(
            " 3 3 1 {} {} {} {}",
            (1u64 << 63) + 2,
            status.code,
            hex(&status.time.words().map(u32::to_le_bytes).concat()),
            hex(&status.user)
        );
        project(&status.order);
        print!(" 10 {} {}", asset.0, removals.len());
        for (user, ids) in removals {
            print!(" {} {}", hex(user), ids.len());
            for id in ids {
                print!(" {id}");
            }
        }
        println!();
    }
}
