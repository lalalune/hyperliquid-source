use crate::bulk;
use chrono::{DateTime, Utc};
use std::{collections::HashMap, hash::Hash, hint::black_box, num::NonZeroU64};

pub struct BucketGuard {
    bucket_millis: NonZeroU64,
    last_bucket: u64,
}

pub struct BucketDecision<'a> {
    name: &'a str,
    threshold: f64,
    secondary: f64,
    due: bool,
}

impl BucketGuard {
    #[inline]
    pub fn guard(&mut self, now: DateTime<Utc>) -> bool {
        let bucket = now.timestamp_millis().max(0) as u64 / self.bucket_millis;
        let due = bucket > self.last_bucket;
        if due {
            self.last_bucket = bucket;
        }
        due
    }
    #[inline]
    pub fn decide<'a>(&mut self, now: DateTime<Utc>, name: &'a str) -> BucketDecision<'a> {
        BucketDecision {
            name,
            threshold: 0.01,
            secondary: 0.05,
            due: self.guard(now),
        }
    }
}

impl BucketDecision<'_> {
    /// Stand-in for 0x5617370.
    pub fn run<K>(self, buckets: &mut RateBuckets<K>) {
        if self.due {
            let own: fn(Self, &mut RateBuckets<K>) = Self::run::<K>;
            bulk!(self.name.as_ptr(), own as *const u8);
            black_box((self.threshold, self.secondary));
            buckets.usage.clear();
        }
    }
}

#[repr(C)]
pub struct RateBuckets<K> {
    head: [u64; 37],
    usage: HashMap<K, u64>,
    window: BucketGuard,
}

impl<K: Hash + Eq + Copy> RateBuckets<K> {
    #[inline]
    pub fn exceeds(&mut self, key: K, amount: u64, limit: u64) -> bool {
        let now = Utc::now();
        self.window.decide(now, "reset_counters").run(self);
        self.charge(&key, amount, limit)
    }

    /// Stand-in for 0x59db3a0.
    fn charge(&mut self, key: &K, amount: u64, limit: u64) -> bool {
        let own: fn(&mut Self, &K, u64, u64) -> bool = Self::charge;
        bulk!(self.head.as_ptr().cast(), own as *const u8);
        let row = self.usage.entry(*key).or_default();
        *row = row.saturating_add(amount);
        *row > limit
    }
}
