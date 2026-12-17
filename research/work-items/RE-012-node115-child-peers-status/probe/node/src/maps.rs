//! Other users of the same map functions. Nothing here is claimed.
use crate::{gossip_rpc::{child_peers, ChildPeer, Log, Status}, opaque};
use parking_lot::RwLock;
use std::{collections::BTreeMap, hint::black_box, net::Ipv4Addr, sync::Arc};

#[inline(never)]
pub fn other(state: &Arc<RwLock<Status>>, log: &mut Log) {
    log.write(("", &child_peers(state)));
}

#[inline(never)]
pub fn walk(map: BTreeMap<Ipv4Addr, ChildPeer>) {
    for x in map {
        unsafe { opaque(black_box(&x) as *const _ as *const u8) }
    }
}

#[inline(never)]
pub fn walk_back(map: BTreeMap<Ipv4Addr, ChildPeer>) {
    let mut x = map.into_iter();
    while let Some(x) = x.next_back() {
        unsafe { opaque(black_box(&x) as *const _ as *const u8) }
    }
}

#[inline(never)]
pub fn same(a: &Status, b: &Status, c: &Status) -> bool {
    a.iter().eq(b.iter()) || b.iter().eq(c.iter()) || a == c
}

