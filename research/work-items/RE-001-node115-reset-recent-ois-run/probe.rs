//! The probe of RE-001-node115-foundation-bucket-run (five callback shapes, kept so that the codegen
//! unit is the same) plus the reset_recent_ois runner of node #115 0x4229fe0. Only recent is credited here.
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
use node115_base::l1_map::L1Map;
use node115_base::time::{NaiveDateTime, Sample};
/// Callers 0x2be608b, 0x54b09bb and 0x54bcffb pass the guard named reset_recent_ois and pointers to
/// row+0x4f0 (last), the block time (now) and row+0x380 (ois, 16-byte rows).
/// last + 60 s saturates at NaiveDateTime::MAX; while now is not later than that, the map is emptied.
pub fn recent(guard: BucketDecision, last: &NaiveDateTime, now: &NaiveDateTime, ois: &mut L1Map<u64, u64>) -> bool {
    guard.run(
        move || {
            if (Sample(*last) + 60.0).0 < *now {
                return;
            }
            *ois = L1Map::default();
        },
        || MAP.lock(),
    )
}
/// Build device, not a claim about the node: a second consumer of the tree makes rustc inline the
/// BTreeMap drop (the dying_next loop at 0x422a210) as #115 does. Without it the drop is a call (1475 B).
#[inline(never)]
pub fn collect_ois(m: std::collections::BTreeMap<u64, u64>) -> Vec<(u64, u64)> {
    m.into_iter().collect()
}
pub fn retain() {
    std::hint::black_box(collect_ois as *const ());
    std::hint::black_box(recent as *const ());
    #[cfg(not(single))]
    {
        std::hint::black_box(wrap as *const ());
        std::hint::black_box(prune as *const ());
        std::hint::black_box(counters as *const ());
        std::hint::black_box(fallback as *const ());
    }
    std::hint::black_box(reset as *const ());
}
