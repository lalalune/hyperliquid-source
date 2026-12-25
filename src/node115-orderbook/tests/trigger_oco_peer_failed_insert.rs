use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, RecordingOverflowSink, Sz};
use node115_orderbook::{
    Book, InsertError, Tpsl, TriggerBook, TriggerCondition, TriggerOrder, UnboundedRiskOracle,
};

fn trigger_order(oid: u64, sz: u64, trigger_px: u64) -> TriggerOrder {
    TriggerOrder {
        oid,
        user: [0x01; 20],
        side: Side::Ask,
        limit_px: Px(100),
        sz: Sz(sz),
        reduce_only: false,
        is_position_tpsl: false,
        trigger: TriggerCondition {
            is_market: false,
            trigger_px: Px(trigger_px),
            tpsl: Tpsl::Tp,
        },
        timestamp: 1_000,
        cloid: None,
        peer_oid: None,
    }
}

#[test]
fn oco_peer_survives_a_rejected_triggered_insert() {
    let mut triggers = TriggerBook::new();
    // oid 1 fires at mark >= 100 but its zero size makes the book reject it.
    triggers.insert(trigger_order(1, 0, 100));
    // oid 2 is its OCO peer and does not fire at this mark.
    triggers.insert(trigger_order(2, 5, 200));
    triggers.link_oco_peers(&[0x01; 20], 1, 2);

    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    let results = triggers.trigger_on_mark(Px(100), 2_000, &mut book, &mut risk, &mut sink);

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].outcome, Err(InsertError::ZeroSize));
    assert_eq!(results[0].cancelled_peer_oid, None);
    // The peer is still resting: nothing reached the book, so the OCO
    // cancellation must not have happened.
    assert!(triggers.get(2).is_some());
    assert_eq!(book.total_open_orders(), 0);
}

#[test]
fn oco_peer_is_cancelled_when_the_triggered_insert_succeeds() {
    let mut triggers = TriggerBook::new();
    triggers.insert(trigger_order(1, 5, 100));
    triggers.insert(trigger_order(2, 5, 200));
    triggers.link_oco_peers(&[0x01; 20], 1, 2);

    let mut book = Book::new();
    let mut risk = UnboundedRiskOracle::default();
    let mut sink = RecordingOverflowSink::default();
    let results = triggers.trigger_on_mark(Px(100), 2_000, &mut book, &mut risk, &mut sink);

    assert_eq!(results.len(), 1);
    assert!(results[0].outcome.is_ok());
    assert_eq!(results[0].cancelled_peer_oid, Some(2));
    assert!(triggers.get(2).is_none());
}
