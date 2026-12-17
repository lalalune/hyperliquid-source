//! Isolate the same L1Map monomorphizations with their public entry API.
use node_runtime::{gossip_config::RootNodeIp, gossip_rpc::PeerConnectionStatus};
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Map = L1Map<RootNodeIp, PeerConnectionStatus>;

#[unsafe(no_mangle)]
pub fn child_entry(map: &mut Map, key: RootNodeIp) -> Entry<'_, RootNodeIp, PeerConnectionStatus> {
    map.entry(key)
}
#[unsafe(no_mangle)]
pub fn child_default(
    row: Entry<'_, RootNodeIp, PeerConnectionStatus>,
) -> &mut PeerConnectionStatus {
    row.or_default()
}
#[unsafe(no_mangle)]
pub fn child_remove(
    row: OccupiedEntry<'_, RootNodeIp, PeerConnectionStatus>,
) -> (RootNodeIp, PeerConnectionStatus) {
    row.remove_entry()
}
#[unsafe(no_mangle)]
pub fn child_get<'a>(map: &'a mut Map, key: &RootNodeIp) -> Option<&'a mut PeerConnectionStatus> {
    map.get_mut(key)
}
