#![forbid(unsafe_code)]
//! Time-weighted decaying average of a perp price.

use std::hint::black_box;
use std::num::NonZeroI32;

use crate::leverage::PerpMeta;

/// 12-byte date and time with a non-zero date word.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time {
    pub date: NonZeroI32,
    pub secs: u32,
    pub nanos: u32,
}

#[derive(Clone, Copy)]
pub struct Delta {
    pub secs: i64,
    pub nanos: i32,
}

/// Boundary for the GOT slot `0x64e0fc0` (body not modelled).
#[inline(never)]
pub fn elapsed(now: &Time, then: &Time) -> Delta {
    black_box((now as *const _ as usize, then as *const _ as usize));
    black_box(Delta { secs: 0, nanos: 0 })
}

impl Delta {
    fn num_seconds(&self) -> i64 {
        if self.secs < 0 && self.nanos > 0 { self.secs + 1 } else { self.secs }
    }

    fn subsec_nanos(&self) -> i32 {
        if self.secs < 0 && self.nanos > 0 { self.nanos - 1_000_000_000 } else { self.nanos }
    }

    fn as_secs_f64(&self) -> f64 {
        self.num_seconds() as f64 + f64::from(self.subsec_nanos()) / 1e9
    }
}

/// Non-negative seconds between two times.
fn seconds_between(now: &Time, then: &Time) -> f64 {
    let secs = elapsed(now, then).as_secs_f64().max(0.0);
    if secs.is_finite() { secs } else { 0.0 }
}

static POW10: [f64; 7] = [1.0, 10.0, 100.0, 1e3, 1e4, 1e5, 1e6];

#[repr(C)]
pub struct Average {
    pub sum: f64,           // +0x00
    pub weight: f64,        // +0x08
    pub window: f64,        // +0x10
    pub samples: u64,       // +0x18
    pub last: Option<Time>, // +0x20
}

impl Average {
    fn reset(&mut self) {
        *self = Self::new(self.window);
    }

    fn new(window: f64) -> Self {
        Self { sum: 0.0, weight: 0.0, window: if window < MIN_WINDOW { MIN_WINDOW } else { window }, samples: 0, last: None }
    }
}

const MIN_WINDOW: f64 = 10.0;

/// Target `0x4525f90` (497 B).
#[inline(never)]
pub fn update_4525f90(average: &mut Average, now: &Time, px: u64, asset: usize, meta: &PerpMeta) {
    let scale = usize::from(6 - meta.info(asset).sz_decimals);
    let px = px as f64 / POW10[scale];
    let dt = match &average.last {
        Some(last) => {
            seconds_between(now, last)
        }
        None => 1.0,
    };
    if matches!(dt.partial_cmp(&average.window), Some(std::cmp::Ordering::Greater)) {
        average.reset();
        return;
    }
    average.last = Some(*now);
    let keep = 1.0 - 1.0 / average.window;
    let sum = average.sum * keep;
    let weight = average.weight * keep;
    average.sum = px.mul_add(dt, sum);
    average.weight = weight + dt;
    average.samples = average.samples.saturating_add(1);
}

#[inline(never)]
pub fn anchor() {
    black_box(elapsed as fn(&Time, &Time) -> Delta);
    black_box(update_4525f90 as fn(&mut Average, &Time, u64, usize, &PerpMeta));
}
