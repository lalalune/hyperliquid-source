#![allow(dead_code)]
#[path = "../../../../../src/node115-base/src/cadence.rs"]
pub mod cadence;
#[path = "../../../../../src/node115-base/src/guards/ema.rs"]
pub mod ema;
#[path = "../../../../../src/node115-base/src/l1_map.rs"]
pub mod l1_map;

use chrono::{NaiveDateTime, TimeDelta};
/// As in `src/node115-base/src/time.rs`.
#[derive(Clone, Copy)]
pub struct Sample(pub NaiveDateTime);
fn delta(period: std::time::Duration) -> TimeDelta {
    TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64)
}
impl std::ops::Add<f64> for Sample {
    type Output = Self;
    fn add(self, seconds: f64) -> Self {
        Self(
            self.0
                .checked_add_signed(delta(cadence::duration_from_seconds(seconds)))
                .unwrap_or(NaiveDateTime::MAX),
        )
    }
}
/// Seconds from `from` to `to`, at least zero.
pub fn seconds_since(to: NaiveDateTime, from: NaiveDateTime) -> f64 {
    let delta = to.signed_duration_since(from);
    let seconds = delta.num_seconds() as f64 + f64::from(delta.subsec_nanos()) / 1e9;
    let seconds = seconds.max(0.);
    if seconds.is_finite() { seconds } else { 0. }
}

impl<K: Ord, V> l1_map::L1Map<K, V> {
    fn shrink(&mut self) {
        if let Self::Large(tree) = self {
            if tree.len() < 32 {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
    }
}
/// `L1Map::retain`, `0x4de2150`.
pub fn retain<K: Ord, V, F: FnMut(&K, &mut V) -> bool>(map: &mut l1_map::L1Map<K, V>, mut f: F) {
    match map {
        l1_map::L1Map::Small(rows) => {
            rows.retain_mut(|(k, v)| f(k, v));
            map.shrink();
        }
        l1_map::L1Map::Large(tree) => {
            tree.retain(f);
            map.shrink();
        }
    }
}

pub fn since(to: &NaiveDateTime, from: &NaiveDateTime) -> f64 { seconds_since(*to, *from) }
