use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, Sz};
use node115_orderbook::{Tpsl, TriggerBook, TriggerCondition, TriggerOrder};

fn trigger(oid: u64, user: u8) -> TriggerOrder {
    TriggerOrder {
        oid,
        user: [user; 20],
        side: Side::Ask,
        limit_px: Px(9_000),
        sz: Sz(10),
        reduce_only: false,
        is_position_tpsl: true,
        trigger: TriggerCondition {
            is_market: false,
            trigger_px: Px(10_500),
            tpsl: Tpsl::Tp,
        },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    }
}

#[test]
fn relinking_clears_the_previous_peer_backlink() {
    let mut triggers = TriggerBook::new();
    for oid in [100, 101, 102] {
        triggers.insert(trigger(oid, 3));
    }
    triggers.link_oco_peers(&[3; 20], 100, 101);
    triggers.link_oco_peers(&[3; 20], 100, 102);
    // 101 must no longer cancel 100: 100 is paired with 102 now.
    assert_eq!(triggers.get(100).unwrap().peer_oid, Some(102));
    assert_eq!(triggers.get(101).unwrap().peer_oid, None);
    assert_eq!(triggers.get(102).unwrap().peer_oid, Some(100));
}

#[test]
fn linking_an_absent_self_or_foreign_peer_changes_nothing() {
    let mut triggers = TriggerBook::new();
    triggers.insert(trigger(100, 3));
    triggers.insert(trigger(200, 4));
    // Absent peer: no one-way pointer that a reused OID would inherit.
    triggers.link_oco_peers(&[3; 20], 100, 999);
    assert_eq!(triggers.get(100).unwrap().peer_oid, None);
    triggers.insert(trigger(999, 3));
    assert_eq!(triggers.get(100).unwrap().peer_oid, None);
    // Self-link and a peer owned by someone else are also no-ops.
    triggers.link_oco_peers(&[3; 20], 100, 100);
    triggers.link_oco_peers(&[3; 20], 100, 200);
    assert_eq!(triggers.get(100).unwrap().peer_oid, None);
    assert_eq!(triggers.get(200).unwrap().peer_oid, None);
}
