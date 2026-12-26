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
fn replacing_a_linked_trigger_clears_the_old_peer_backlink() {
    let mut triggers = TriggerBook::new();
    triggers.insert(trigger(100, 3));
    triggers.insert(trigger(101, 3));
    triggers.link_oco_peers(&[3; 20], 100, 101);

    // A fresh order reusing oid 100, with no peer of its own, replaces the
    // linked one. 101 must not keep cancelling oid 100 as its OCO peer.
    let replaced = triggers.insert(trigger(100, 3)).unwrap();
    assert_eq!(replaced.peer_oid, Some(101));
    assert_eq!(triggers.get(100).unwrap().peer_oid, None);
    assert_eq!(triggers.get(101).unwrap().peer_oid, None);
}

#[test]
fn replacing_with_the_same_peer_keeps_the_mutual_link() {
    let mut triggers = TriggerBook::new();
    triggers.insert(trigger(100, 3));
    triggers.insert(trigger(101, 3));
    triggers.link_oco_peers(&[3; 20], 100, 101);

    let mut replacement = trigger(100, 3);
    replacement.peer_oid = Some(101);
    triggers.insert(replacement);
    assert_eq!(triggers.get(100).unwrap().peer_oid, Some(101));
    assert_eq!(triggers.get(101).unwrap().peer_oid, Some(100));
}
