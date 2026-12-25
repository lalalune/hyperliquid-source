//! Compression counters per endpoint. #115 names this module in net_utils/src/tcp/lz4_stats.rs.
use crate::keys::{Direction, RegistryKey, start_task};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, atomic::AtomicU64};

static TASK: LazyLock<()> = LazyLock::new(|| unsafe { start_task(true) });
static MAP: LazyLock<Mutex<HashMap<RegistryKey, Compression>>> = LazyLock::new(Default::default);

#[derive(Clone)]
pub struct Compression {
    direction: Direction,
    port: u16,
    raw: Arc<AtomicU64>,
    encoded: Arc<AtomicU64>,
    blocks: Arc<AtomicU64>,
}

impl Compression {
    pub fn get(direction: Direction, ip: Ipv4Addr, port: u16) -> Self {
        LazyLock::force(&TASK);
        MAP.lock()
            .entry(RegistryKey((ip, port, direction)))
            .or_insert_with(|| Self {
                raw: Arc::default(),
                encoded: Arc::default(),
                blocks: Arc::default(),
                port,
                direction,
            })
            .clone()
    }
}
