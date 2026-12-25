//! Compile only. The minute counter of a profiled lock (0x4770c90) with the timed reset that #115 calls.
//!
//! `src/net-utils/src/rw_lock/minute.rs` gives the bytes of 0x4770c90 as well, but its call at +527 goes to a function
//! of its own, which adds the time to a map in net_utils. In #115 the call goes to 0x4780430, the timed run of
//! base/src/bucket_guard.rs: it takes the shared map at 0x64efc58, makes the observer `bucket_guard/{name}` and records
//! one value there. Here the counter hands its decision to that function.
use guardenv::{MAP, Observer, create, record};
use node115_base::time::{unix_millis, utc_now};
use parking_lot::Mutex;
use std::{cell::Cell, num::NonZeroU64};
use timed::{BucketDecision, BucketObserver};

#[path = "../../../../../src/node115-base/src/bucket_guard/timed.rs"]
mod timed;

impl BucketObserver for Observer {
    #[inline(always)]
    fn create(threshold: f64, name: &str) -> Self {
        create(0, threshold, name)
    }
    #[inline(always)]
    fn configure(mut self, secondary: f64, limit: u64) -> Self {
        self.data.secondary = Some(secondary);
        Self { data: self.data, tail: self.tail, limit }
    }
    #[inline(always)]
    fn record(&mut self, count: u64, seconds: f64) {
        record(self, count, seconds);
    }
}

pub struct Window {
    width_ms: NonZeroU64,
    minute: u64,
    // The timed run holds a shared reference to the guard; #115 does not load the mutex again after the call.
    count: Cell<u64>,
}

impl Window {
    fn advance(&mut self, now_ms: u64) -> bool {
        let minute = now_ms / self.width_ms;
        let due = minute > self.minute;
        if due {
            self.minute = minute;
        }
        due
    }
}

pub struct MinuteCounter(Mutex<Window>);

impl MinuteCounter {
    pub fn increment(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut window = self.0.lock();
        // The time is a temporary of this statement: its slot stays apart from that of the decision.
        BucketDecision {
            name: "profiled_rw_lock_increment",
            threshold: 0.01,
            secondary: 0.05,
            due: window.advance(unix_millis(&utc_now())),
        }
        .run(|| window.count.set(0), || MAP.lock());
        window.count.set(window.count.get().saturating_add(1));
    }
}
