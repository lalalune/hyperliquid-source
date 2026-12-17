//! Linux #115. Compare a single owner's queue before recursive cancellation.
use exchange::{
    assets::{
        qtys::{NoopOverflowSink, RecordingOverflowSink},
        PerpAsset, Px, Side, Sz,
    },
    orderbook::{tif_name_codec::Tif, Book, InsertOrderRequest},
    perp_fill_size::PerpMatchProgress,
};
use std::{
    collections::VecDeque,
    io::{self, BufRead},
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|w| w.parse::<i128>().unwrap());
        let mut next = || words.next().unwrap();
        let position = next() as i64;
        let asset = PerpAsset(next() as u64);
        let count = next();
        let user = std::array::from_fn(|i| i as u8);
        let mut book = Book::new();
        let mut queue = VecDeque::new();
        let mut active = vec![];
        let initial = InsertOrderRequest {
            oid: 0,
            user,
            side: Side::Bid,
            limit_px: Px(81),
            sz: Sz(1),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 0,
            cloid: None,
        };
        book.append_resting(&initial, Sz(1), None, &mut NoopOverflowSink)
            .unwrap();
        book.record_resting_fill(0, Sz(1), &mut NoopOverflowSink)
            .unwrap();
        book.cancel_order(&user, 0, &mut NoopOverflowSink).unwrap();
        for _ in 0..count {
            let oid = next() as u64;
            let side = Side::from_raw_byte(next() as u8);
            let limit_px = Px(next() as u64);
            let sz = Sz(next() as u64);
            let cap = next();
            let state = next();
            queue.push_back((oid, (cap >= 0).then_some(Sz(cap as u64))));
            if state == 0 {
                let request = InsertOrderRequest {
                    oid,
                    side,
                    sz,
                    limit_px,
                    reduce_only: true,
                    ..initial
                };
                book.append_resting(&request, sz, None, &mut NoopOverflowSink)
                    .unwrap();
                active.push(oid);
            }
        }
        assert!(words.next().is_none());
        book.restore_reduce_only_orders(user, queue);
        let mut sink = RecordingOverflowSink::default();
        let pass =
            PerpMatchProgress::reconcile_reductions(&mut book, asset, user, position, &mut sink)
                .unwrap();
        let mut out = vec![
            book.total_sz().0,
            book.last_trade_px().unwrap().0,
            sink.events.len() as u64,
        ];
        out.extend(
            active
                .into_iter()
                .map(|id| book.get_order(id).unwrap().sz.0),
        );
        for side in [Side::Bid, Side::Ask] {
            out.extend(book.l2_levels(side, 16).iter().map(|l| l.sz.0));
        }
        let queue = book.take_reduce_only_orders(&user);
        out.push(queue.len() as u64);
        out.extend(queue.into_iter().map(|(id, _)| id));
        out.push(pass.cancellations.len() as u64);
        for row in &pass.cancellations {
            assert_eq!(row.user, user);
            out.extend([row.oid, u64::from(row.code)]);
        }
        out.push(pass.changes.len() as u64);
        let mut out = out.into_iter().map(|n| n.to_string()).collect::<Vec<_>>();
        for rec in pass.changes {
            assert_eq!(rec.route.record_width(), 0x2b8);
            out.push(
                rec.prefix[..77]
                    .iter()
                    .map(|v| format!("{:02x}", v.unwrap()))
                    .collect(),
            );
        }
        println!("{}", out.join(" "));
    }
}
