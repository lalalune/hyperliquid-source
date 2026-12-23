//! node #115 0x3673a10 (the median_risk_free_rate bucket step) and the BucketDecision::run
//! instance 0x422c960 it calls. split and guardenv::weighted_median are stand-ins for 0x36740c0
//! and 0x41f9720 (call contracts only, no body credit). MIT.
#![forbid(unsafe_code)]
use core::num::NonZeroU64;
use guardenv::{Cfg, MAP, Observer, create, record, weighted_median};
use node115_base::l1_map::L1Map;
use node115_base::time::NaiveDateTime;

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

/// A 20-byte account address, wrapped in the 48-byte row and unwrapped in the pair.
#[derive(Clone, Copy)]
pub struct A(pub [u8; 20]);

/// One vote row ((voter, rate), time). The NaiveDate niche at +0x20 is the loop end test.
pub type Row = ((A, f64), NaiveDateTime);

/// The bucket guard at +0x30. There is no zero test before the division: the period is nonzero.
pub struct Guard {
    pub period: NonZeroU64,
    pub last: u64,
}

/// Layout stand-in for the state the caller passes in rdi: only these offsets are read.
#[repr(C)]
pub struct RiskFree {
    pub rate: Option<f64>,
    pub votes: L1Map<[u8; 20], (f64, NaiveDateTime)>,
    pub guard: Guard,
}

/// A zero-sized local the work closure captures by reference (only its stack address is stored).
pub struct Marker;

/// Stand-in for 0x36740c0: rows to keep and rows to drop.
#[inline(never)]
fn split(state: &RiskFree, now: NaiveDateTime) -> (Vec<Row>, Vec<Row>) {
    std::hint::black_box((state, now));
    std::hint::black_box((Vec::new(), Vec::new()))
}

#[inline(never)]
fn median_rate(state: &mut RiskFree, now: &NaiveDateTime, cfg: Cfg, flag: bool, name: &str) -> bool {
    let bucket = now.and_utc().timestamp_millis().max(0) as u64 / state.guard.period;
    let due = bucket > state.guard.last;
    if due {
        state.guard.last = bucket;
    }
    let marker = Marker;
    let guard = BucketDecision { name, threshold: 0.01, secondary: 0.05, due };
    guard.run(
        || {
            let (kept, expired) = split(state, *now);
            if !expired.is_empty() {
                for ((a, _), _) in expired {
                    state.votes.remove(&a.0);
                }
            }
            let pairs: Vec<([u8; 20], f64)> = kept.into_iter().map(|((a, r), _)| (a.0, r)).collect();
            if let Some(m) = weighted_median(&cfg, &pairs) {
                state.rate = Some(m);
            }
            // Build device: three more captures whose uses #115 does not show (dead code here).
            if cfg!(debug_assertions) {
                std::hint::black_box((&flag, &name, &marker));
            }
        },
        || MAP.lock(),
    )
}

pub fn retain() {
    std::hint::black_box(median_rate as *const ());
}
