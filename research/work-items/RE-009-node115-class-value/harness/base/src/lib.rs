//! Shared map and the overflow report.
pub mod l1_map;
use std::{hint::black_box, panic::Location};

/// Repeats a statement, which makes a stand-in body too large to be inlined.
#[macro_export]
macro_rules! repeated {
    ($s:expr) => { repeated!(@ $s; 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0) };
    (@ $s:expr; $($n:literal)*) => { $({ let _ = $n; $s; })* };
}

/// Stand-in for the map of another library: a search of its rows.
#[repr(C)]
pub struct IndexMap<K, V> { rows: Vec<(K, V)>, table: [u64; 4], keys: [u64; 2] }

impl<K: Eq, V> IndexMap<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        repeated!(black_box(self.table[0]).checked_add(black_box(1)).unwrap());
        self.rows.iter().find(|row| row.0 == *key).map(|row| &row.1)
    }
}

#[inline(never)]
pub fn overflow_event(kind: u32, at: &'static Location<'static>) {
    black_box((kind, at));
}

/// Zero for a value that is not finite, else the value held between the limits.
pub fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else if v < lo || v > hi {
        v.clamp(lo, hi)
    } else {
        v
    }
}

/// Name of the native token. The second reference keeps its text out of sight until the crates are linked.
pub static NATIVE: &&str = &"HYPE";
