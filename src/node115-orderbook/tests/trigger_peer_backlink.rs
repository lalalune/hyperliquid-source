use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{Book, UnboundedRiskOracle};
use node115_orderbook::{Tpsl, TriggerBook, TriggerCondition, TriggerOrder};

fn trigger(oid: u64, tpsl: Tpsl, trigger_px: u64, limit_px: u64) -> TriggerOrder {
    TriggerOrder {
        oid,
        user: [3; 20],
        side: Side::Ask,
        limit_px: Px(limit_px),
        sz: Sz(10),
        reduce_only: false,
        is_position_tpsl: true,
        trigger: TriggerCondition {
            is_market: false,
            trigger_px: Px(trigger_px),
            tpsl,
        },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    }
}

#[test]
fn cancelling_a_peer_clears_the_backlink_so_a_reused_oid_survives() {
    let mut triggers = TriggerBook::new();
    triggers.insert(trigger(400, Tpsl::Tp, 10_500, 9_000));
    triggers.insert(trigger(401, Tpsl::Sl, 9_500, 9_400));
    triggers.link_oco_peers(&[3; 20], 400, 401);

    // Cancel one side of the OCO pair: the survivor must not keep naming
    // the removed OID as its peer.
    assert_eq!(triggers.cancel(&[3; 20], 400).unwrap().oid, 400);
    assert_eq!(triggers.get(401).unwrap().peer_oid, None);

    // An unrelated order reuses OID 400. When 401 fires it must not
    // cancel the replacement through the stale backlink.
    triggers.insert(trigger(400, Tpsl::Tp, 10_500, 9_000));
    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let fired = triggers.trigger_on_mark(Px(9_000), 2, &mut book, &mut risk, &mut NoopOverflowSink);
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].oid, 401);
    assert_eq!(fired[0].cancelled_peer_oid, None);
    assert!(triggers.get(400).is_some());
}

#[test]
fn replacing_an_oid_and_cancel_all_also_clear_backlinks() {
    let mut triggers = TriggerBook::new();
    triggers.insert(trigger(400, Tpsl::Tp, 10_500, 9_000));
    triggers.insert(trigger(401, Tpsl::Sl, 9_500, 9_400));
    triggers.link_oco_peers(&[3; 20], 400, 401);

    // Replacing 400 with an order that names no peer clears 401's link.
    let old = triggers.insert(trigger(400, Tpsl::Tp, 11_000, 9_100)).unwrap();
    assert_eq!(old.peer_oid, Some(401));
    assert_eq!(triggers.get(401).unwrap().peer_oid, None);

    // A live mutual link still cancels the peer on fire, and cancel_all
    // leaves no backlink behind for a later OID reuse.
    triggers.link_oco_peers(&[3; 20], 400, 401);
    let removed = triggers.cancel_all_for_user(&[3; 20]);
    assert_eq!(removed.len(), 2);
    triggers.insert(trigger(401, Tpsl::Sl, 9_500, 9_400));
    assert_eq!(triggers.get(401).unwrap().peer_oid, None);
    assert!(triggers.get(400).is_none());
}
