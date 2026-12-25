//! Offline node #115 perpetual resting append, including priority and free slots.
use exchange::{
    assets::{qtys::RecordingOverflowSink, PerpAsset, Px, Side},
    orchestrator::Exchange,
    orderbook::{tif_name_codec::Tif, UnboundedRiskOracle},
    perp_match_entry::PerpMatchEntry,
    perp_order_ids::PerpBookOrder,
    perp_pretrade::PerpRiskOrder,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let side = Side::from_raw_byte(input.next().unwrap() as u8);
        let price = input.next().unwrap();
        let asset = PerpAsset(input.next().unwrap());
        let opened = input.next().unwrap();
        let reuse = input.next().unwrap() != 0;
        let cloids = input.next().unwrap();
        let reduce = input.next().unwrap();
        let lots = input.next().unwrap();
        let original = input.next().unwrap();
        let n = input.next().unwrap();
        let user = std::array::from_fn(|j| j as u8);
        let mut ex = Exchange::new();
        ex.open_orders.counts.insert(user, opened);
        let mut sink = RecordingOverflowSink::default();
        let mut entries = vec![];
        let base = PerpRiskOrder {
            asset,
            user,
            side,
            price,
            lots: 1,
            tif: Tif::Gtc,
            timestamp: 60000,
            immediate: false,
            crosses: false,
            risk_flag: false,
            reduce_only: false,
            client_id: None,
            bid: 0,
        };
        if reuse {
            let book = ex.perp_books.entry_or_default(asset);
            for oid in [1, 2] {
                let pending = PerpBookOrder { oid, order: base, builder: None };
                book.insert_order(
                    pending.as_book_request(),
                    &mut UnboundedRiskOracle::default(),
                    &mut sink,
                )
                .unwrap();
            }
            for oid in [1, 2] {
                book.cancel_order(&user, oid, &mut sink).unwrap();
            }
        }
        for i in 0..n {
            let bid = input.next().unwrap() as u32;
            let oid = input.next().unwrap();
            let order = PerpRiskOrder {
                lots: lots + i,
                bid,
                reduce_only: (reduce >> i) & 1 != 0,
                client_id: ((cloids >> i) & 1 != 0).then_some([(i + 1) as u8; 16]),
                ..base
            };
            let entry = PerpMatchEntry {
                pending: PerpBookOrder { oid, order, builder: None },
                price: Px(price),
                requested_lots: original + i,
            };
            let diff = ex.append_perp_rest(&entry, &mut sink).unwrap();
            entries.push((oid, diff.prefix));
        }
        let book = ex.perp_books.get(&asset).unwrap();
        let level = book.l2_levels(side, 1)[0];
        print!(
            "{} {} {} {} {}",
            book.total_sz().0,
            level.sz.0,
            level.n_orders,
            ex.open_orders.counts[&user],
            sink.events.len()
        );
        for (oid, prefix) in entries {
            let r = book.get_order(oid).unwrap();
            let priority = book.order_priority(oid);
            let word =
                |i: usize| u64::from_le_bytes(std::array::from_fn(|j| prefix[i + j].unwrap()));
            let client = r.cloid.map_or(0, |id| {
                assert_eq!(book.get_order_by_cloid(&user, id), Some(r));
                u128::from_le_bytes(id)
            });
            let before = if word(8) != 0 {
                word(16)
            } else {
                assert!(prefix[16..24].iter().all(Option::is_none));
                0
            };
            let bytes = prefix[24..77]
                .iter()
                .map(|b| format!("{:02x}", b.unwrap()))
                .collect::<String>();
            assert!(prefix[77..].iter().all(Option::is_none));
            print!(
                " {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                (book.open_order_count(&r.user) == n) as u8,
                r.reduce_only as u8,
                client,
                r.sz.0,
                r.orig_sz.0,
                r.reduce_only as u8,
                priority.is_some() as u8,
                priority.unwrap_or(0),
                r.timestamp,
                r.prev.map_or(0, |v| v + 1),
                r.next.map_or(0, |v| v + 1),
                word(0),
                word(8),
                before,
                bytes
            );
        }
        println!();
    }
}
