#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::time::Duration;

#[inline(never)]
pub fn duration_from_seconds(secs: f64) -> Duration {
    black_box(Duration::from_secs_f64(black_box(secs)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample(pub NaiveDateTime);

fn delta(period: Duration) -> TimeDelta {
    TimeDelta::nanoseconds(period.as_nanos().min(i64::MAX as u128) as i64)
}

impl Ord for Sample {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for Sample {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::ops::Add<f64> for Sample {
    type Output = Self;

    fn add(self, seconds: f64) -> Self {
        Self(
            self.0
                .checked_add_signed(delta(duration_from_seconds(seconds)))
                .unwrap_or(NaiveDateTime::MAX),
        )
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Small(v) => v
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| v.get(idx).map(|(_, val)| val)),
            L1Map::Large(m) => m.get(key),
        }
    }
}
