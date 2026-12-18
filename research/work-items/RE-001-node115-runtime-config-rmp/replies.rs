#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
pub struct LatencyJailConfig {
    dry_run: bool,
    latency_ema_jail_threshold: Threshold,
}
#[derive(Serialize)]
pub struct AbciContextMeta {
    hardfork_version: u64,
    initial_height: u64,
    height: u64,
    scheduled_freeze_height: Option<u64>,
    consensus_time: NaiveDateTime,
    wall_clock_time: NaiveDateTime,
}
#[derive(Serialize)]
pub struct Threshold(f64);
pub struct BinaryHash([u8; 32]);
impl Serialize for BinaryHash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 66], &self.0, s)
    }
}
#[derive(Serialize)]
pub struct VisorTimeLock {
    seen_time: NaiveDateTime,
    binary_hash: BinaryHash,
    socially_verified: bool,
    quorum_verified: bool,
}
fn main() {
    use std::hint::black_box as keep;
    keep(rmp_serde::to_vec_named::<LatencyJailConfig> as *const ());
    keep(rmp_serde::to_vec_named::<VisorTimeLock> as *const ());
    keep(rmp_serde::to_vec_named::<AbciContextMeta> as *const ());
    keep(serde_json::to_vec_pretty::<VisorTimeLock> as *const ());
}
