//! Definitions the #115 dex_registry code imports from the foundation crate (MIT).
//! Copies of src/node115-base/src/l1_map.rs (get) and src/node115-base/src/cadence.rs
//! (duration_from_seconds), plus the saturating add of RE-007-node115-dex-registry-time-gate.
#![forbid(unsafe_code)]
use chrono::{NaiveDateTime, TimeDelta};
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

/// Hybrid sorted map (node115-base l1_map.rs). Defining it here, outside the calling crate,
/// is what gives the #115 register allocation (see the local_map negative control).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

/// Shared f64-seconds conversion (#115 0x15ed960, called through GOT 0x64e0f70).
#[must_use]
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(bounded as u64)
    })
}

/// Advance a timestamp, stopping at the last representable instant. Defined outside the
/// calling crate so that ThinLTO inlines it late (MAX fallback stays three memory operands).
pub fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}
