//! Other users of the same map functions. Nothing here is claimed.
use crate::gossip_rpc::Client;
use base::l1_map::L1Map;

#[inline(never)]
pub fn first(map: &mut std::collections::BTreeMap<u64, Client>) -> Option<(u64, Client)> {
    map.pop_first();
    map.pop_first()
}

#[inline(never)]
pub fn other(map: &mut L1Map<u64, Client>, a: Client, b: Client) -> Option<(u64, Client)> {
    map.insert(1, a);
    map.pop_first();
    map.clear();
    map.insert(2, b);
    map.clear();
    map.pop_first()
}
