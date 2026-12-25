//! Traffic registry, 0x4781450.
use crate::{Direction, RegistryKey};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::{collections::HashMap, net::Ipv4Addr, sync::{Arc, LazyLock}, time::Instant};
unsafe extern "Rust" { fn report_traffic(); }
static TASK: LazyLock<()> = LazyLock::new(|| unsafe { report_traffic() });
static TRAFFIC: LazyLock<Mutex<HashMap<RegistryKey, Traffic>>> = LazyLock::new(Default::default);
#[repr(C)]
#[derive(Clone)]
pub struct Traffic { requested: Arc<AtomicU64>, previous: Arc<AtomicU64>, sampled_at: Arc<Mutex<Instant>> }
impl Traffic {
    pub fn get(direction: Direction, ip: Ipv4Addr, port: u16) -> Self {
        LazyLock::force(&TASK);
        TRAFFIC.lock().entry(RegistryKey((ip, port, direction))).or_insert_with(|| Self {
            requested: Arc::default(), previous: Arc::default(), sampled_at: Arc::new(Mutex::new(Instant::now())),
        }).clone()
    }
}
#[inline(never)]
pub fn totals() -> u64 { TRAFFIC.lock().values().map(|c| c.requested.load(Relaxed) + c.previous.load(Relaxed)).sum() }
