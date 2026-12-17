//! ReserveAccumulator is compared. EmaTracker is a stand-in: only the call to its writer is compared.
use node_base::{Notional, Seconds, Units};
use serde::Serialize;
use std::hint::black_box as keep;

#[derive(Serialize, Clone)]
pub enum SampleTime {
    Never,
    Time([u32; 3]),
}
#[derive(Serialize, Clone)]
pub struct EmaTracker {
    pub num: f64,
    pub denom: f64,
    pub decay_duration: Seconds,
    pub last_sample_time: SampleTime,
    pub n_samples: u64,
}
#[derive(Serialize, Clone)]
pub struct ReserveAccumulator {
    pub spot: Units,
    pub order_ntl: Notional,
    pub max_px: f64,
    pub ema: EmaTracker,
}
#[inline(never)]
fn shared<T: Serialize>(value: &T) -> Vec<u8> {
    rmp_serde::to_vec_named(value).unwrap()
}
#[inline(never)]
fn owned<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = rmp_serde::Serializer::new(Vec::new());
    value.serialize(&mut out).unwrap();
    out.into_inner()
}
pub fn run() {
    let ema = EmaTracker { num: 1.0, denom: 2.0, decay_duration: Seconds(3.0), last_sample_time: SampleTime::Never, n_samples: 4 };
    let row = keep(ReserveAccumulator { spot: Units(1), order_ntl: Notional(2), max_px: 3.0, ema: ema.clone() });
    keep(shared(&row));
    keep(owned(&row));
    keep(shared(&vec![row.clone()]));
    keep(owned(&vec![row.clone()]));
    keep(shared(&ema));
    keep(owned(&ema));
}
