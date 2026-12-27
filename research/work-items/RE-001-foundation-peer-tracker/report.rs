//! Types shared with the other table users in the peer counter probe.
use node115_base::bucket_guard::BucketGuard;
use node115_base::time::NaiveDateTime;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::num::NonZeroU64;

#[repr(C)]
pub struct Period {
    pub millis: NonZeroU64,
    pub last: u64,
}

impl Period {
    // The quotient for a nonpositive timestamp is zero. Stale samples
    // leave the previous bucket intact. This decision precedes the work.
    #[inline]
    pub fn advance(&mut self, now: &NaiveDateTime) -> bool {
        let timestamp = now.and_utc().timestamp_millis().max(0) as u64;
        let bucket = timestamp / self.millis;
        let due = bucket > self.last;
        if due {
            self.last = bucket;
        }
        due
    }

    #[inline(never)]
    pub fn last_bucket_start_time(&self) -> NaiveDateTime {
        BucketGuard {
            bucket_millis: self.millis.get(),
            last_bucket: self.last,
        }
        .last_bucket_start_time()
    }
}

#[derive(Clone, Copy, Ord, PartialOrd, PartialEq, Eq)]
pub struct Key20(pub [u8; 20]);

impl Hash for Key20 {
    // The hash call at 0x4e52940 writes a fixed 20 bytes.
    #[inline(always)]
    fn hash<H: Hasher>(&self, hasher: &mut H) {
        hasher.write(&self.0)
    }
}

#[repr(C)]
#[derive(Default)]
pub struct Usage {
    pub amount: u64,
    pub requests: u64,
}

#[derive(Clone, Copy)]
pub struct AlertConfig {
    pub bucket_limit_mult_threshold: f64,
}

// Retain the shared growth method across the crate boundary.
#[inline(never)]
pub fn extra(table: &mut HashMap<Key20, Usage>, count: usize) {
    let _ = table.try_reserve(count);
}

// Callback slots in this harness stand for operations that can unwind.
// The probe supplies empty callbacks. The tests also record calls and
// inject failures at these boundaries.
pub const RESET: usize = 0;
pub const OBSERVE: usize = 1;

#[inline(never)]
pub fn boundary(index: usize) {
    let callbacks: [fn(); 2] = [|| {}, || {}];
    black_box(callbacks)[index]();
}
