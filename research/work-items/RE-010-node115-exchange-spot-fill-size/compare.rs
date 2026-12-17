//! Spot maker size writes after settlement, #115.
use exchange::{
    assets::{
        qtys::{NoopOverflowSink, RecordingOverflowSink},
        Px, Side, SpotAsset, Sz,
    },
    orderbook::{Level, OrderRecord, OrderSlab},
    perp_fill_size::FillSizes,
    perp_match_size::MakerStatus,
    spot_fill_size::SpotMatchProgress,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let [old,fill,book,level,remaining,traded,asset,price,oid,side,status,present]:[u64;12]=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect::<Vec<_>>().try_into().unwrap();
        let user = std::array::from_fn(|i| i as u8);
        let order = OrderRecord {
            oid,
            user,
            side: Side::from_raw_byte(side as u8),
            limit_px: Px(price),
            sz: Sz(old),
            orig_sz: Sz(old),
            reduce_only: false,
            timestamp: 4,
            cloid: None,
            prev: None,
            next: None,
            peer_oid: None,
            parent_oid: None,
            child_oids: vec![],
        };
        let mut slab = OrderSlab::new();
        let mut queue = Level::default();
        let mut total = Sz(0);
        let slot = slab
            .insert_and_link(
                order.clone(),
                &mut queue,
                None,
                &mut total,
                &mut NoopOverflowSink,
            )
            .unwrap();
        queue.total_sz = Sz(level);
        total = Sz(book);
        let mut sink = RecordingOverflowSink::default();
        let mut progress = SpotMatchProgress {
            remaining: Sz(remaining),
            traded: Sz(traded),
            last_price: Some(Px(99)),
            ..Default::default()
        };
        let status = [
            MakerStatus::Capacity,
            MakerStatus::ReduceOnly,
            MakerStatus::SelfTrade,
            MakerStatus::Unchanged,
        ][status as usize];
        let sizes = (present != 0).then(|| FillSizes {
            price: Px(price),
            traded: Sz(fill),
            maker_remaining: slab
                .reduce_order_sz(slot, Sz(fill), &mut queue, &mut total, &mut sink)
                .unwrap(),
        });
        progress.record(SpotAsset(asset), &order, status, sizes, &mut sink);
        let mut row = [
            slab.get(slot).unwrap().sz.0,
            total.0,
            queue.total_sz.0,
            progress.remaining.0,
            progress.traded.0,
            progress.last_price.unwrap().0,
            present,
        ]
        .map(|n| n.to_string())
        .to_vec();
        row.push(if let Some(rec) = progress.changes.first() {
            assert_eq!(rec.route.record_width(), 0x2c8);
            rec.prefix[..77]
                .iter()
                .map(|v| format!("{:02x}", v.unwrap()))
                .collect()
        } else {
            "-".into()
        });
        for values in [&progress.statuses, &progress.cancellations] {
            row.push(values.len().to_string());
            for v in values {
                assert_eq!(v.user, user);
                row.push(v.oid.to_string());
                row.push(v.code.to_string());
            }
        }
        row.push(
            progress
                .removals
                .get(&user)
                .map_or("-".into(), |ids| ids[0].to_string()),
        );
        row.push(sink.events.len().to_string());
        println!("{}", row.join(" "));
    }
}
