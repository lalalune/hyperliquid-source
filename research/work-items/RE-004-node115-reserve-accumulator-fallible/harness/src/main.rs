use serde::Serialize;
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize, Clone, Copy)]
pub struct Units(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Notional(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Seconds(pub f64);
#[derive(Serialize, Clone)]
pub enum SampleTime { Never, Time([u32; 3]) }
#[derive(Serialize, Clone)]
pub struct EmaTracker { pub num: f64, pub denom: f64, pub decay_duration: Seconds, pub last_sample_time: SampleTime, pub n_samples: u64 }
#[derive(Serialize, Clone)]
pub struct ReserveAccumulator { pub spot: Units, pub order_ntl: Notional, pub max_px: f64, pub ema: EmaTracker }
fn main() {
    keep(rmp_serde::to_vec_named::<ReserveAccumulator> as *const ());
    keep(rmp_serde::to_vec_named::<Vec<ReserveAccumulator>> as *const ());
    keep(rmp_serde::to_vec_named::<EmaTracker> as *const ());
}
