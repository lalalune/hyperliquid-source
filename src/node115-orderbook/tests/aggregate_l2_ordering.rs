use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, Sz};
use node115_orderbook::{L2Level, aggregate_l2_levels};

#[test]
fn aggregate_l2_levels_preserves_unsigned_price_order_when_bucket_exceeds_i64_max() {
    let ask_levels = [
        L2Level {
            px: Px(100),
            sz: Sz(1),
            n_orders: 1,
        },
        L2Level {
            px: Px(i64::MAX as u64),
            sz: Sz(2),
            n_orders: 1,
        },
    ];

    // Rounding i64::MAX up at 2 sig figs yields 9_300_000_000_000_000_000 (> i64::MAX).
    // Best ask must remain Px(100), not wrap negative in i64 and sort ahead of Px(100).
    let top1 = aggregate_l2_levels(&ask_levels, Side::Ask, Some(2), None, 1);
    assert_eq!(top1.len(), 1);
    assert_eq!(top1[0].px, Px(100));

    let top2 = aggregate_l2_levels(&ask_levels, Side::Ask, Some(2), None, 2);
    assert_eq!(
        top2.iter().map(|l| l.px).collect::<Vec<_>>(),
        vec![Px(100), Px(9_300_000_000_000_000_000)]
    );

    // Bids must stay sorted strictly descending even when a bucket exceeds i64::MAX.
    let bid_levels = [
        L2Level {
            px: Px(100),
            sz: Sz(1),
            n_orders: 1,
        },
        L2Level {
            px: Px(10_000_000_000_000_000_000),
            sz: Sz(3),
            n_orders: 1,
        },
    ];
    let bids = aggregate_l2_levels(&bid_levels, Side::Bid, Some(2), None, 2);
    assert_eq!(
        bids.iter().map(|l| l.px).collect::<Vec<_>>(),
        vec![Px(10_000_000_000_000_000_000), Px(100)]
    );
}
