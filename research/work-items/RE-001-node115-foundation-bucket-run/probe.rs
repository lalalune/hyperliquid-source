//! Preserve the five observed callback shapes. The opaque work calls have no body credit.
#![forbid(unsafe_code)]
use guardenv::{MAP, Observer, create, record};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-base/src/bucket_guard/timed.rs"]
mod timed;
use timed::{BucketDecision, BucketObserver};
impl BucketObserver for Observer {
    #[inline(always)]
    fn create(threshold: f64, name: &str) -> Self {
        create(0, threshold, name)
    }
    #[inline(always)]
    fn configure(mut self, secondary: f64, limit: u64) -> Self {
        self.data.secondary = Some(secondary);
        Self {
            data: self.data,
            tail: self.tail,
            limit,
        }
    }
    #[inline(always)]
    fn record(&mut self, count: u64, seconds: f64) {
        record(self, count, seconds);
    }
}
#[inline(never)]
fn work(a: u64, b: u64, c: u64, d: u64) {
    std::hint::black_box((a, b, c, d));
}
#[inline(never)]
fn three(a: u64, b: u64, c: u64) {
    std::hint::black_box((a, b, c));
}
#[inline(never)]
fn reset_counters(a: &mut [u64; 50]) {
    std::hint::black_box(a);
}
pub fn wrap(guard: BucketDecision, a: u64, b: u64, c: u64, d: u64) -> bool {
    guard.run(move || work(a, b, c, d), || MAP.lock())
}
pub fn prune(guard: BucketDecision, a: u64, b: u64, c: u64) -> bool {
    guard.run(move || three(a, b, c), || MAP.lock())
}
pub fn counters(guard: BucketDecision, a: &mut [u64; 50]) -> bool {
    guard.run(move || reset_counters(a), || MAP.lock())
}
pub fn reset(guard: BucketDecision, p: &mut &mut [u64; 4]) -> bool {
    guard.run(move || p[3] = 0, || MAP.lock())
}
pub fn fallback(
    guard: BucketDecision,
    out: &mut u64,
    pending: &mut Option<u64>,
    factor: &u64,
    default: &u64,
) -> bool {
    guard.run(
        move || {
            *out = if let Some(value) = *pending {
                let Some(product) = value.checked_mul(*factor) else {
                    *pending = None;
                    return;
                };
                product
            } else {
                *default
            };
            *pending = None;
        },
        || MAP.lock(),
    )
}
pub fn retain() {
    #[cfg(not(single))]
    {
        std::hint::black_box(wrap as *const ());
        std::hint::black_box(prune as *const ());
        std::hint::black_box(counters as *const ());
        std::hint::black_box(fallback as *const ());
    }
    std::hint::black_box(reset as *const ());
}
