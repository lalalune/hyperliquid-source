//! Byte counters per endpoint. #115 names this module in net_utils/src/tcp/traffic_recorder.rs.
use crate::keys::{Direction, RegistryKey, start_task};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, atomic::AtomicU64};
use std::time::Instant;

static TASK: LazyLock<()> = LazyLock::new(|| unsafe { start_task(false) });
static MAP: LazyLock<Mutex<HashMap<RegistryKey, Traffic>>> = LazyLock::new(Default::default);

#[repr(C)]
#[derive(Clone)]
pub struct Traffic {
    requested: Arc<AtomicU64>,
    previous: Arc<AtomicU64>,
    sampled_at: Arc<Mutex<Instant>>,
}

impl Traffic {
    pub fn get(direction: Direction, ip: Ipv4Addr, port: u16) -> Self {
        LazyLock::force(&TASK);
        MAP.lock()
            .entry(RegistryKey((ip, port, direction)))
            .or_insert_with(|| Self {
                requested: Arc::default(),
                previous: Arc::default(),
                sampled_at: Arc::new(Mutex::new(Instant::now())),
            })
            .clone()
    }
}
