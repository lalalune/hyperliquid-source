//! RE-010. Maker removal after a perpetual sweep on node #115.
use exchange::{
    assets::{NoopOverflowSink, PerpAsset, Px, Side, Sz},
    orchestrator::Exchange,
    orderbook::{
        link_peers, tif_name_codec::Tif, InsertOrderRequest, OrderRelations, UnboundedRiskOracle,
    },
    perp_fill_size::{MakerOutcome, PerpMatchProgress},
};
use std::io::{self, BufRead};

fn hex(data: &[Option<u8>]) -> String {
    data.iter().map(|b| format!("{:02x}", b.unwrap())).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let side = if input.next().unwrap() == 0 {
            Side::Bid
        } else {
            Side::Ask
        };
        let asset = PerpAsset(input.next().unwrap());
        let users = input.next().unwrap();
        let user = |i: u64| {
            let mut u: [u8; 20] = std::array::from_fn(|j| j as u8);
            if (users >> i) & 1 != 0 {
                u[19] = 0x99;
            }
            u
        };
        let price = |i: u64| {
            Px(if side == Side::Bid {
                50000 - i / 4 * 1000
            } else {
                50000 + i / 4 * 1000
            })
        };
        let oid = |i: u64| 503 - 13 * i;
        let mut ex = Exchange::new();
        let mut sink = NoopOverflowSink;
        for i in 0..8 {
            ex.perp_books
                .insert_order(
                    asset,
                    InsertOrderRequest {
                        oid: oid(i),
                        user: user(i),
                        side,
                        limit_px: price(i),
                        sz: Sz(10 + i),
                        tif: Tif::Gtc,
                        reduce_only: false,
                        timestamp: 1,
                        cloid: None,
                    },
                    &mut UnboundedRiskOracle::default(),
                    &mut sink,
                )
                .unwrap();
        }
        let book = ex.perp_books.get_mut(&asset).unwrap();
        let mut pairs = || {
            (0..input.next().unwrap())
                .map(|_| (input.next().unwrap(), input.next().unwrap()))
                .collect::<Vec<_>>()
        };
        for (i, j) in pairs() {
            link_peers(book, &user(i), oid(i), oid(j));
        }
        for (i, j) in pairs() {
            book.find_order_mut(&user(i), oid(i)).unwrap().parent_oid = Some(oid(j));
            book.find_order_mut(&user(j), oid(j))
                .unwrap()
                .child_oids
                .push(oid(i));
        }
        let mut progress = PerpMatchProgress::default();
        for (i, c) in pairs() {
            if c == 0 {
                book.record_resting_fill(oid(i), Sz(10 + i), &mut sink)
                    .unwrap();
            }
            progress.statuses.push(MakerOutcome {
                user: user(i),
                oid: oid(i),
                code: c as u8,
            });
        }
        for (i, c) in pairs() {
            progress.cancellations.push(MakerOutcome {
                user: user(i),
                oid: oid(i),
                code: c as u8,
            });
        }
        assert_eq!(input.next(), None);
        let removed = ex.remove_perp_makers(asset, &progress, &mut sink).unwrap();
        let book = ex.perp_books.get(&asset).unwrap();
        print!("{} {}", removed.len(), book.total_sz().0);
        for r in removed {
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
