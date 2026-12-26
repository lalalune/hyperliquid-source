//! Order peer links and parent-child detach compaction grounded in node #115
//! (`RE-006-book-peer-links-115`: `0x58e4300`, `0x58e48e0`, `0x58e4ec0`, `0x58e5510`).

use node115_fees::UserAddress;

use crate::slab::{OrderRecord, OrderSlab, SlabIndex};

/// Trait abstracting lookup of a user's mutable order record by `(user, oid)`.
pub trait OrderRelations {
    fn find_order_mut(&mut self, user: &UserAddress, oid: u64) -> Option<&mut OrderRecord>;
}

/// Mutual peer link for `#115` `0x58e4300` / `0x58e48e0`, made atomic:
/// both orders must already exist for `user` and be distinct, otherwise
/// nothing changes. Writing a one-way pointer at an absent OID would let
/// an unrelated order later reusing that OID be treated as this order's
/// peer, and relinking must clear a previous peer's backlink or the old
/// peer would still act on an order now paired with someone else. This
/// mirrors the atomic `TriggerBook::link_oco_peers` contract.
pub fn link_peers(
    store: &mut impl OrderRelations,
    user: &UserAddress,
    first_oid: u64,
    second_oid: u64,
) {
    if first_oid == second_oid {
        return;
    }
    let Some(first_old_peer) = store.find_order_mut(user, first_oid).map(|o| o.peer_oid) else {
        return;
    };
    let Some(second_old_peer) = store.find_order_mut(user, second_oid).map(|o| o.peer_oid) else {
        return;
    };
    for old_peer in [first_old_peer, second_old_peer].into_iter().flatten() {
        if old_peer != first_oid
            && old_peer != second_oid
            && let Some(old) = store.find_order_mut(user, old_peer)
            && matches!(old.peer_oid, Some(peer) if peer == first_oid || peer == second_oid)
        {
            old.peer_oid = None;
        }
    }
    if let Some(first) = store.find_order_mut(user, first_oid) {
        first.peer_oid = Some(second_oid);
    }
    if let Some(second) = store.find_order_mut(user, second_oid) {
        second.peer_oid = Some(first_oid);
    }
}

/// Parent detach matching `#115` `0x58e4ec0` / `0x58e5510`:
/// - Finds `oid` for `user`, unconditionally clears `parent_oid` to `None`, and returns early
///   if there was no previous parent.
/// - Otherwise finds the parent order by `(user, old_parent_oid)` and compacts `child_oids`
///   in place, removing EVERY occurrence of `oid`.
pub fn detach_from_parent(store: &mut impl OrderRelations, user: &UserAddress, oid: u64) {
    let old_parent = match store.find_order_mut(user, oid) {
        Some(order) => order.parent_oid.take(),
        None => return,
    };
    let Some(parent_oid) = old_parent else {
        return;
    };
    if let Some(parent) = store.find_order_mut(user, parent_oid) {
        parent.child_oids.retain(|&child| child != oid);
    }
}

/// Helper to look up a slab order by `(slab_index, user)` with exact 20-byte owner check.
#[inline]
pub fn find_owned_slot_mut<'a>(
    slab: &'a mut OrderSlab,
    slot: SlabIndex,
    user: &UserAddress,
) -> Option<&'a mut OrderRecord> {
    let rec = slab.get_mut(slot)?;
    if &rec.user == user { Some(rec) } else { None }
}
