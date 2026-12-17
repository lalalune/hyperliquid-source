//! RE-010 #3919. Slot membership and the release join at #115 VA 0x23d0268.
use exchange::{
    assets::{NoopOverflowSink, PerpAsset, Px, Side, Sz},
    orchestrator::Exchange,
    orderbook::{
        tif_name_codec::Tif, FillEvent, InsertOrderRequest, OrderRelations, UnboundedRiskOracle,
    },
    perp_rest_risk::{PerpFillError, RestCancelError},
    trading::OrderError,
};

#[test]
fn cancellation_counts_only_indexed_slots() {
    check_removal(false);
}

#[test]
fn maker_exhaustion_counts_only_indexed_slots() {
    check_removal(true);
}

fn check_removal(exhaust: bool) {
    let asset = PerpAsset(0);
    let user = [1; 20];
    let mut sink = NoopOverflowSink;
    for owner in [user, [2; 20]] {
        let mut ex = Exchange::new();
        let book = ex.perp_books.entry_or_default(asset);
        for (oid, account) in [(41, user), (42, owner)] {
            book.insert_order(
                InsertOrderRequest {
                    oid,
                    user: account,
                    side: Side::Bid,
                    limit_px: Px(if oid == 42 { 100 } else { 99 }),
                    sz: Sz(1),
                    tif: Tif::Gtc,
                    reduce_only: false,
                    timestamp: 0,
                    cloid: None,
                    builder: None,
                },
                &mut UnboundedRiskOracle::default(),
                &mut sink,
            )
            .unwrap();
        }
        // Corruption control only. Change the slab owner without moving the
        // slot between sets. The queried user still has a different live slot.
        if owner != user {
            book.find_order_mut(&owner, 42).unwrap().user = user;
        }
        assert_eq!(book.get_order(42).unwrap().user, user);
        let indexed = book.open_orders_for_user(&user).iter().any(|r| r.oid == 42);
        assert_eq!(indexed, owner == user);
        let before = book.open_order_count(&user);
        ex.open_orders.counts.insert(user, 3);

        // No clearinghouse was registered. Both paths must attempt release.
        if exhaust {
            let fill = FillEvent {
                maker: user,
                maker_oid: 42,
                taker: [99; 20],
                taker_oid: 43,
                taker_side: Side::Ask,
                px: Px(100),
                sz: Sz(1),
            };
            assert_eq!(
                ex.apply_perp_fill(asset, fill, &mut sink, |_| panic!()),
                Err(PerpFillError::AfterUnlink(OrderError::InvalidLayout))
            );
        } else {
            assert_eq!(
                ex.cancel_perp_rest(asset, &user, 42, &mut sink, |_| panic!()),
                Err(RestCancelError::AfterUnlink(OrderError::InvalidLayout))
            );
        }
        let book = ex.perp_books.get(&asset).unwrap();
        assert!(book.get_order(42).is_none());
        assert_eq!(book.open_orders_for_user(&user)[0].oid, 41);
        assert_eq!(book.open_order_count(&user), before - u64::from(indexed));
        let count = ex.open_orders.counts[&user];
        // The packet compares both rows to the decoded count path.
        println!("indexed={indexed} account={count}");
        assert_eq!(count, if indexed { 2 } else { 3 });
    }
}
