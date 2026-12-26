use node115_assets::pdi::Side;
use node115_assets::qtys::{Px, Sz};
use node115_fees::UserAddress;
use node115_orderbook::relations::{OrderRelations, link_peers};
use node115_orderbook::OrderRecord;

#[derive(Default)]
struct Store(Vec<OrderRecord>);

impl OrderRelations for Store {
    fn find_order_mut(&mut self, user: &UserAddress, oid: u64) -> Option<&mut OrderRecord> {
        self.0.iter_mut().find(|o| o.oid == oid && &o.user == user)
    }
}

fn order(oid: u64, user: u8) -> OrderRecord {
    OrderRecord {
        oid,
        user: [user; 20],
        side: Side::Bid,
        limit_px: Px(100),
        sz: Sz(10),
        orig_sz: Sz(10),
        reduce_only: false,
        timestamp: 1,
        tif: None,
        cloid: None,
        builder: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: Vec::new(),
    }
}

fn peer(store: &Store, oid: u64) -> Option<u64> {
    store.0.iter().find(|o| o.oid == oid).unwrap().peer_oid
}

#[test]
fn relinking_clears_the_previous_peer_backlink() {
    let mut store = Store(vec![order(100, 3), order(101, 3), order(102, 3)]);
    link_peers(&mut store, &[3; 20], 100, 101);
    link_peers(&mut store, &[3; 20], 100, 102);
    assert_eq!(peer(&store, 100), Some(102));
    assert_eq!(peer(&store, 101), None);
    assert_eq!(peer(&store, 102), Some(100));
}

#[test]
fn linking_an_absent_self_or_foreign_peer_changes_nothing() {
    let mut store = Store(vec![order(100, 3), order(200, 4)]);
    // Absent peer: no one-way pointer that a reused OID would inherit.
    link_peers(&mut store, &[3; 20], 100, 999);
    assert_eq!(peer(&store, 100), None);
    store.0.push(order(999, 3));
    assert_eq!(peer(&store, 100), None);
    assert_eq!(peer(&store, 999), None);
    // Self-link and a peer owned by someone else are also no-ops.
    link_peers(&mut store, &[3; 20], 100, 100);
    link_peers(&mut store, &[3; 20], 100, 200);
    assert_eq!(peer(&store, 100), None);
    assert_eq!(peer(&store, 200), None);
}
