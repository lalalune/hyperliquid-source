use base::{l1_map::L1Map, *};
use parking_lot::Mutex;
use std::sync::Arc;

#[repr(C)]
pub struct Cache { other: [u64; 6], clients: L1Map<Round, Signed> }

#[repr(C)]
pub struct GossipRpc { other: [u64; 6], cache: Arc<Mutex<Cache>>, start: Round }

impl GossipRpc {
    #[inline(never)]
    pub fn retain_client(&self, client: Signed) {
        let mut cache = self.cache.lock();
        let last = *cache.clients.last().map(|(round, _)| round).unwrap_or(&self.start);
        if client.block.certificate().header.round != last {
            cache.clients.clear();
        }
        cache.clients.insert(next(client.block.round()), client);
        while cache.clients.len() > 150_000 {
            cache.clients.pop_first().unwrap();
        }
    }
}
