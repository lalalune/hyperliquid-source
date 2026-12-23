//! Median of a value that validators report.
use crate::time::*;
use crate::{L1Map, User};
use serde::Deserialize as De;
use std::num::NonZeroU64;

#[derive(De)] pub struct LatestValue { pub t: Time, pub v: f64 }
#[derive(De)] pub struct MedianStreamTracker { pub v: L1Map<User, LatestValue>, pub b: BucketGuard, pub m: Option<f64> }
#[derive(De)] pub struct ValidatorL1StreamTracker { pub risk_free_rate: MedianStreamTracker }
impl Default for ValidatorL1StreamTracker {
    /// No reports, one bucket per day. A call in every reader of the node.
    #[inline(never)]
    fn default() -> Self { ValidatorL1StreamTracker { risk_free_rate: MedianStreamTracker { v: L1Map::default(), b: BucketGuard::new(NonZeroU64::new(86_400_000).unwrap()), m: None } } }
}
