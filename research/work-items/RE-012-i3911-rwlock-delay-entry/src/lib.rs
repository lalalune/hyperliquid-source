//! Independently authored Rust reconstruction of the node #115
//! `net_utils/src/rw_lock.rs` blocked-writer delay recording path (`0x4771f70`)
//! and its `FxHashMap<ReadSite, WriterDelay>` entry (`0x476f260`) and
//! `rustc-hash 2.1.0` key-hasher (`0x477e2b0`) callees.

#![forbid(unsafe_code)]

use parking_lot::Mutex;
use rustc_hash::FxBuildHasher;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CodeLocation {
    pub file: &'static str,
    pub line: u32,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReadSite {
    Caller(CodeLocation),
    Named(&'static str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WriterDelay {
    pub count: u64,
    pub total_seconds: f64,
    pub max_seconds: f64,
}

#[repr(C)]
pub struct LockTrackingState {
    _prefix: [u64; 22],
    pub by_reader: HashMap<ReadSite, WriterDelay, FxBuildHasher>,
}

/// Lock the per-reader sample map at `+0xb8`, insert or locate `site`, and
/// accumulate `count`, sanitized/saturated `total_seconds`, and `max_seconds`.
#[inline(never)]
pub fn record_delay(mutex: &Mutex<LockTrackingState>, site: ReadSite, seconds: f64) {
    let mut guard = mutex.lock();
    let entry = guard.by_reader.entry(site).or_default();
    entry.count = entry.count.saturating_add(1);
    let sum = entry.total_seconds + seconds;
    entry.total_seconds = if sum.is_infinite() && sum.is_sign_positive() {
        u64::MAX as f64
    } else if sum.is_finite() && sum >= 0.0 {
        sum
    } else {
        0.0
    };
    entry.max_seconds = if entry.max_seconds > seconds {
        entry.max_seconds
    } else {
        seconds
    };
}
