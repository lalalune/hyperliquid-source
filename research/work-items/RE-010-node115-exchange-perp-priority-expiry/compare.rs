//! Replay the insertion decisions, final queue links and priority state.
use exchange::{
    assets::{NoopOverflowSink, Px, Side, Sz},
    orderbook::{LevelDiffEvent, OrderRecord, OrderSlab, PriorityLevelQueue},
};
use std::io::{self, BufRead};

fn slot(index: Option<usize>) -> usize {
    index.map_or(0, |i| i + 1)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let seconds = f64::from_bits(fields.next().unwrap());
        let side = Side::from_raw_byte(fields.next().unwrap() as u8);
        let n = fields.next().unwrap() as usize;
        let stale = fields.next().unwrap();
        let mut queue = PriorityLevelQueue::new();
        if stale > 0 {
            queue
                .priority_ring
                .push_back(exchange::orderbook::PriorityRingEntry {
                    oid: 9000,
                    priority: 1,
                    timestamp: 0,
                });
            if stale == 2 {
                queue.level.cursor = Some(9999);
            }
        }
        let mut slab = OrderSlab::new();
        let mut total = Sz(0);
        let mut diffs = vec![];
        for i in 0..n {
            let timestamp = fields.next().unwrap();
            let bid = fields.next().unwrap() as u32;
            let oid = fields.next().unwrap();
            let order = OrderRecord {
                oid,
                user: std::array::from_fn(|i| i as u8),
                side,
                limit_px: Px(50_000),
                sz: Sz(4 + i as u64),
                orig_sz: Sz(10 + i as u64),
                timestamp,
                reduce_only: false,
                cloid: None,
                prev: None,
                next: None,
                peer_oid: None,
                parent_oid: None,
                child_oids: vec![],
            };
            queue.expire_priority(&slab, timestamp, seconds);
            let index = queue
                .insert_resting(
                    &mut slab,
                    order,
                    (bid != 0).then_some(bid),
                    timestamp,
                    &mut total,
                    &mut diffs,
                    &mut NoopOverflowSink,
                )
                .unwrap();
            assert_eq!(index, i);
        }
        assert!(fields.next().is_none());
        print!("{}", slot(queue.level.cursor));
        for (i, diff) in diffs.into_iter().enumerate() {
            let LevelDiffEvent::OrderInserted {
                insert_before_oid, ..
            } = diff
            else {
                unreachable!()
            };
            let order = slab.get(i).unwrap();
            print!(
                " {} {} {}",
                insert_before_oid.unwrap_or(0),
                slot(order.prev),
                slot(order.next)
            );
        }
        print!(" {}", queue.priority_orders.len());
        for (key, index) in queue.priority_orders {
            print!(" {} {} {}", key.oid, key.priority, index);
        }
        print!(" {}", queue.priority_ring.len());
        for row in queue.priority_ring {
            print!(" {} {} {}", row.oid, row.priority, row.timestamp);
        }
        println!();
    }
}
