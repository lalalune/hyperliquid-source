//! Bucketed rolling window constructor (node 115 0x36738e0..0x3673a02, 290 B).
//! The 56-byte value holds an empty ring, the period and the initial bucket.

use super::BucketGuard;
use crate::time::{unix_millis, NaiveDateTime};
use std::collections::VecDeque;
use core::num::NonZeroU64;

/// Interval cap applied before the millisecond conversion (0x367391e, 0x2a300 s).
pub const MAX_WINDOW_SECS: u64 = 172_800;
/// The initial bucket never precedes the end of the first 365 days (0x3673938).
pub const YEAR_MILLIS: u64 = 31_536_000_000;

#[derive(Clone, Debug)]
pub struct BucketWindow<T> {
    pub entries: VecDeque<T>,
    pub guard: BucketGuard,
    pub pending: u64,
}

impl<T> BucketWindow<T> {
    pub fn new(seconds: NonZeroU64, now: &NaiveDateTime) -> Self {
        let bucket_millis = seconds.get().min(MAX_WINDOW_SECS) * 1_000;
        let floor = YEAR_MILLIS / bucket_millis;
        let current = unix_millis(now) / bucket_millis;
        Self {
            entries: VecDeque::new(),
            guard: BucketGuard { bucket_millis, last_bucket: floor.max(current) },
            pending: 0,
        }
    }
}

/// Monomorphic instance for the object comparison (8-byte aligned elements).
pub fn new_u64_window(seconds: NonZeroU64, now: &NaiveDateTime) -> BucketWindow<u64> {
    BucketWindow::new(seconds, now)
}
