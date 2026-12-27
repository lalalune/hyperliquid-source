//! Traffic registry 0x4781450, its report task 0x4781880 and the task start 0x4780990.
use crate::{Direction, RegistryKey};
use base::{liner::{DailyLiner, into_hourly, open_liner}, lu};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::{collections::HashMap, hint::black_box, net::Ipv4Addr, sync::{Arc, LazyLock}, time::Instant};
/// 0x64fdc60.
static TASK: LazyLock<()> = LazyLock::new(|| lu::spawn("traffic_logger", true, report(into_hourly(open_liner("tcp_traffic")))));
/// 0x64fdc20.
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
    #[inline(never)]
    fn rate(&self) -> f64 {
        let total = self.requested.load(Relaxed);
        let mut at = self.sampled_at.lock();
        let now = Instant::now();
        let seconds = now.duration_since(*at).as_secs_f64();
        *at = now;
        total.saturating_sub(self.previous.swap(total, Relaxed)) as f64 / seconds
    }
}
fn order(row: &(RegistryKey, f64)) -> u64 {
    let bits = row.1.to_bits();
    if row.1.is_sign_negative() { bits } else { bits ^ (i64::MAX as u64) }
}
/// Stand-in for the row writer 0x476f920.
#[inline(never)]
fn write_rows(liner: &mut DailyLiner, mut rows: Vec<(RegistryKey, f64)>) -> [u32; 3] {
    black_box((liner, &mut rows));
    black_box([1, 2, 3])
}
fn rates() -> Vec<(RegistryKey, f64)> {
    let mut rows: Vec<_> = TRAFFIC.lock().iter().map(|(k, c)| (*k, c.rate())).collect();
    rows.sort_by_key(order);
    rows
}
fn report(mut liner: DailyLiner) -> impl Future<Output = ()> + Send {
    async move {
        loop {
            lu::delay(30.0).await;
            let rows = rates();
            write_rows(&mut liner, rows);
        }
    }
}
#[inline(never)]
pub fn totals() -> u64 { TRAFFIC.lock().values().map(|c| c.requested.load(Relaxed) + c.previous.load(Relaxed)).sum() }
