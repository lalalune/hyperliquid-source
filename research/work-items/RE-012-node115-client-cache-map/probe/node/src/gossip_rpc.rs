//! node/src/gossip_rpc.rs: the cache of recent client blocks. Names and sizes are stand-ins.
use crate::release;
use base::l1_map::L1Map;
use parking_lot::Mutex;
use std::sync::Arc;

macro_rules! dropped {
    ($($name:ident $kind:literal $words:literal)*) => { $(
        pub struct $name(pub [u64; $words]);
        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { release(self as *mut _ as *mut u8, $kind) }
            }
        }
    )* };
}
dropped!(Rest 1 4);

/// Its release cannot unwind, so the rows are plain data.
pub type Commits = Vec<[u64; 3]>;

pub struct Info {
    pub hash: [u64; 2],
    pub round: u64,
}

/// 0x90 bytes; the first word has room for tags.
#[repr(C)]
pub struct Certificate {
    pub votes: L1Map<u64, u64>,
    pub info: Info,
    pub rest: Rest,
    pub more: [u64; 3],
    pub end: [u64; 1],
}

pub enum Parent {
    Certificate(Certificate),
    Timeout(Timeout),
}

#[repr(C)]
pub struct Timeout {
    pub certificate: Certificate,
    pub info: Info,
    pub other: Option<Certificate>,
}

#[repr(C)]
pub struct Block {
    pub head: [u64; 3],
    pub parent: Parent,
}

impl Parent {
    fn certificate(&self) -> &Certificate {
        match self {
            Parent::Certificate(x) => x,
            Parent::Timeout(x) => x.other.as_ref().unwrap_or(&x.certificate),
        }
    }

    fn info(&self) -> &Info {
        match self {
            Parent::Certificate(x) => &x.info,
            Parent::Timeout(x) => &x.info,
        }
    }
}

pub struct Client {
    pub block: Arc<Block>,
    pub commits: Arc<Commits>,
}

#[repr(C)]
pub struct Cache {
    pub other: [u64; 6],
    pub clients: L1Map<u64, Client>,
}

#[repr(C)]
pub struct GossipRpc {
    pub other: [u64; 6],
    pub cache: Arc<Mutex<Cache>>,
    pub start: u64,
}

impl GossipRpc {
    /// 0x5a5d5a0. Not claimed: two address computations come in the other order.
    #[inline(never)]
    pub fn retain_client(&self, client: Client) {
        let mut cache = self.cache.lock();
        let last = *cache.clients.last().map(|(round, _)| round).unwrap_or(&self.start);
        if client.block.parent.certificate().info.round != last {
            cache.clients.clear();
        }
        let round = client.block.parent.info().round.saturating_add(1);
        cache.clients.insert(round, client);
        while cache.clients.len() > 150_000 {
            cache.clients.pop_first().unwrap();
        }
    }
}
