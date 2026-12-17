//! RE-010. Spot maker removal, records and collateral on #115.
use exchange::{
    action_dispatch::accounts::AccountState,
    assets::{
        OverflowKind, Px, RecordingOverflowSink, Side, SpotAsset, SpotPairMeta, SpotTokenMeta, Sz,
        Token,
    },
    clock::ExchangeTime,
    orchestrator::Exchange,
    orderbook::{link_peers, tif_name_codec::Tif, InsertOrderRequest, OrderRelations},
    perp_fill_size::MakerOutcome,
    spot_fill_size::SpotMatchProgress,
};
use std::io::{self, BufRead};

fn hex(data: &[Option<u8>]) -> String {
    data.iter().map(|b| format!("{:02x}", b.unwrap())).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [tag, asset, decimals, hold, count, index, size] =
            std::array::from_fn(|_| input.next().unwrap());
        let side = Side::from_raw_byte(tag as u8);
        let asset = SpotAsset(asset);
        let user = std::array::from_fn(|j| j as u8);
        let mut ex = Exchange::new();
        ex.spot_meta.tokens = vec![
            SpotTokenMeta {
                sz_decimals: 0,
                wei_decimals: decimals as u8
            };
            2
        ];
        ex.spot_meta.universe = vec![
            SpotPairMeta {
                base: Token(1),
                quote: Token(0)
            };
            6
        ];
        ex.open_orders.counts.insert(user, count);
        let mut accounts = AccountState::default();
        let balance = accounts
            .rewards
            .spot
            .user_states
            .entry(user)
            .or_default()
            .entry(tag as usize)
            .or_default();
        balance.total = u64::MAX;
        balance.hold = hold;
        let mut sink = RecordingOverflowSink::default();
        let book = ex.spot_orders.book_mut(asset);
        let price = |i: u64| {
            Px(if side == Side::Bid {
                50000 - i / 4 * 1000
            } else {
                50000 + i / 4 * 1000
            })
        };
        let oid = |i: u64| 503 - 13 * i;
        for i in 0..8 {
            let lots = if i == index { size } else { 10 + i };
            book.append_resting(
                &InsertOrderRequest {
                    oid: oid(i),
                    user,
                    side,
                    limit_px: price(i),
                    sz: Sz(lots.max(20 + i)),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 1,
                    cloid: None,
                },
                Sz(lots.max(1)),
                None,
                &mut sink,
            )
            .unwrap();
            if lots == 0 {
                book.record_resting_fill(oid(i), Sz(1), &mut sink).unwrap();
            }
        }
        let mut pairs = || {
            (0..input.next().unwrap())
                .map(|_| (input.next().unwrap(), input.next().unwrap()))
                .collect::<Vec<_>>()
        };
        for (i, j) in pairs() {
            link_peers(book, &user, oid(i), oid(j));
        }
        for (i, j) in pairs() {
            book.find_order_mut(&user, oid(i)).unwrap().parent_oid = Some(oid(j));
            book.find_order_mut(&user, oid(j))
                .unwrap()
                .child_oids
                .push(oid(i));
        }
        let mut entries = || {
            pairs()
                .into_iter()
                .map(|(i, code)| MakerOutcome {
                    user,
                    oid: oid(i),
                    code: code as u8,
                })
                .collect()
        };
        let progress = SpotMatchProgress {
            statuses: entries(),
            cancellations: entries(),
            ..Default::default()
        };
        assert_eq!(input.next(), None);
        let now = ExchangeTime::from_words([0xf6401a, 345, 456]).unwrap();
        let removed = ex
            .remove_spot_makers(asset, &progress, &mut accounts, now, &mut sink)
            .unwrap();
        let book = ex.spot_orders.books.get(&asset).unwrap();
        let balance = &accounts.rewards.spot.user_states[&user][&(tag as usize)];
        let mask = accounts
            .rewards
            .credited_tokens
            .get(&user)
            .into_iter()
            .flatten()
            .fold(0u64, |a, &b| a | (1 << b));
        assert!(sink.events.iter().all(|&e| e == OverflowKind::UnsignedSub));
        print!(
            "{} {} {} {} {mask} {} {}",
            book.total_sz().0,
            balance.total,
            balance.hold,
            ex.open_orders.counts[&user],
            removed.len(),
            sink.events.len()
        );
        for r in removed {
            assert_eq!(r.time, now);
            assert_eq!(r.level_change().route.record_width(), 712);
            let p = r.level_change().prefix;
            assert!(p[16..32].iter().chain(&p[77..]).all(Option::is_none));
            print!(" {} {} {}", r.code, hex(&p[..16]), hex(&p[32..77]));
        }
        let levels = book.l2_levels(side, 2);
        for j in [0, 4] {
            if let Some(level) = levels.iter().find(|l| l.px == price(j)) {
                print!(" 1 {} {}", level.sz.0, level.n_orders);
            } else {
                print!(" 0 0 0");
            }
        }
        for i in 0..8 {
            if let Some(r) = book.get_order(oid(i)) {
                print!(
                    " 1 {} {} {} {} {}",
                    r.prev.map_or(0, |v| v + 1),
                    r.next.map_or(0, |v| v + 1),
                    r.parent_oid.unwrap_or(0),
                    r.peer_oid.unwrap_or(0),
                    r.child_oids.len()
                );
                for child in &r.child_oids {
                    print!(" {child}");
                }
            } else {
                print!(" 0");
            }
        }
        println!();
    }
}
