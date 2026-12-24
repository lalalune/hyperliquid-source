use exchange::assets::{PerpAsset, Px, Side, Sz};
use exchange::orderbook::{tif_name_codec::Tif, Book, InsertOrderRequest, Tpsl, TriggerCondition};
use exchange::perp_match_entry::OpenOrderState;
use exchange::perp_stored_status::PerpTriggerRule;
use exchange::perp_trigger_cleanup::PerpStoredOrder;
use std::collections::BTreeSet;

fn stored(user: [u8; 20], oid: u64, cloid: [u8; 16]) -> PerpStoredOrder {
    PerpStoredOrder {
        order: InsertOrderRequest {
            oid,
            user,
            side: Side::Ask,
            limit_px: Px(1_000),
            sz: Sz(10),
            tif: Tif::Gtc,
            reduce_only: true,
            timestamp: 0,
            cloid: Some(cloid),
            builder: None,
        },
        rule: PerpTriggerRule::Fixed {
            condition: TriggerCondition {
                is_market: true,
                trigger_px: Px(900),
                tpsl: Tpsl::Sl,
            },
            unspecified: false,
        },
        parent_oid: None,
        peer_oid: None,
        child_oids: vec![],
    }
}

#[test]
fn reconcile_cancelling_stored_order_clears_its_cloid_entry() {
    let user = [0x33; 20];
    let asset = PerpAsset(0);
    let cloid = [0xAB; 16];
    let mut state = OpenOrderState::default();
    state
        .perp_stored
        .entry((asset, user))
        .or_default()
        .insert(42, stored(user, 42, cloid));
    state.counts.insert(user, 1);
    let mut book = Book::new();
    book.track_cloid(user, cloid, 42);

    // The position closed, so the reduce-only stored order is cancelled.
    let removed = state
        .reconcile_stored_orders(
            asset,
            &BTreeSet::from([user]),
            None,
            Some(&mut book),
            |_| 0,
        )
        .unwrap();

    assert_eq!(removed.len(), 1);
    assert_eq!(book.cloid_oid(&user, cloid), None);
}

#[test]
fn reconcile_keeps_cloid_entry_taken_over_by_a_newer_order() {
    let user = [0x44; 20];
    let asset = PerpAsset(0);
    let cloid = [0xCD; 16];
    let mut state = OpenOrderState::default();
    state
        .perp_stored
        .entry((asset, user))
        .or_default()
        .insert(42, stored(user, 42, cloid));
    state.counts.insert(user, 1);
    let mut book = Book::new();
    // A newer order with the same client ID took over the tracker entry.
    book.track_cloid(user, cloid, 43);

    let removed = state
        .reconcile_stored_orders(
            asset,
            &BTreeSet::from([user]),
            None,
            Some(&mut book),
            |_| 0,
        )
        .unwrap();

    assert_eq!(removed.len(), 1);
    assert_eq!(book.cloid_oid(&user, cloid), Some(43));
}
