//! #115 RateBuckets::charge at 0x59db3a0 (852 bytes), keyed by IpAddr.
//! The body is the node's form: plain inserts into the alert and multiplier
//! maps and one bool result. src/net-utils/src/rate_limiter.rs keeps a later,
//! corrected form (crossing limit kept, (excess, alert) pair), so the struct
//! is restated here with the same repr(C) layout and the #115 body.
//! Nothing here is executed; main only keeps the roots.
use net_utils::rate_config::{LogFields, MultiplierStore, TrackedMultiplier};
use net_utils::rate_limiter::{AlertConfig, LimitSource, Usage};
use node115_base::bucket_guard::BucketGuard;
use node115_base::time::NaiveDateTime;
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::{fmt, net::IpAddr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stateless store: the tracker at owner +0x28 is 0x50 bytes with a one-word
/// error. Only the report path is reached from charge.
struct Store;

impl MultiplierStore for Store {
    type Error = anyhow::Error;
    fn now(&self) -> NaiveDateTime {
        unreachable!()
    }
    fn is_file(&self, _: &str) -> bool {
        unreachable!()
    }
    fn write_default(&self, _: &str, _: u64) -> anyhow::Result<()> {
        unreachable!()
    }
    fn modified(&self, _: &str) -> anyhow::Result<NaiveDateTime> {
        unreachable!()
    }
    fn load(&self, _: &str) -> anyhow::Result<u64> {
        unreachable!()
    }
    fn report(&self, _: fmt::Arguments<'_>) {
        unreachable!()
    }
    #[track_caller]
    fn report_with(&self, fields: LogFields, message: fmt::Arguments<'_>) {
        report::log(fields, message);
    }
}

/// Only the leading ownership word (absence sentinel at 0x59db661) and the
/// 0xb0 size are observed. The writer at 0x4e3ecc0 takes the (start, key)
/// record by reference and returns its sample through a result pointer.
#[repr(C)]
struct Output {
    owner: Vec<u8>,
    unresolved: [u8; 152],
}

impl Output {
    #[inline(never)]
    fn write(&mut self, record: (NaiveDateTime, IpAddr)) -> [u64; 3] {
        black_box((&mut *self, record));
        [0; 3]
    }
}

type Source = TrackedMultiplier<Store>;

#[repr(C)]
pub struct RateBuckets {
    alert: Option<AlertConfig>,
    name: String,
    source: Option<Source>,
    observer: Option<Output>,
    usage: HashMap<IpAddr, Usage>,
    window: BucketGuard,
    exempt: fn(IpAddr) -> bool,
    over_multiplier: HashMap<IpAddr, u64>,
    rejected: HashSet<IpAddr>,
    alerts: HashMap<IpAddr, u64>,
}

const _: () = {
    assert!(std::mem::size_of::<Option<Source>>() == 0x50);
    assert!(std::mem::size_of::<Option<Output>>() == 0xb0);
    assert!(std::mem::size_of::<RateBuckets>() == 0x200);
};

impl RateBuckets {
    #[inline(never)]
    pub fn charge(&mut self, key: IpAddr, amount: u64, limit: u64) -> bool {
        if (self.exempt)(key) {
            return false;
        }
        let row = self.usage.entry(key).or_default();
        // The node keeps both the plain sum and the saturated value and selects on the
        // overflow flag (cmovb then cmovae at 0x59db4d1). A bare saturating_add folds to
        // one cmovb. `if sum < row.amount` in place of the flag gives the same instructions.
        let (sum, overflow) = row.amount.overflowing_add(amount);
        let saturated = row.amount.saturating_add(amount);
        row.amount = if overflow { saturated } else { sum };
        if let Some(config) = self.alert
            && row.amount as f64 > limit as f64 * config.bucket_limit_mult_threshold
        {
            self.alerts.insert(key, limit);
        }
        row.requests = row.requests.saturating_add(1);
        if let Some(source) = &self.source
            && row.amount > limit.saturating_mul(source.multiplier())
        {
            self.over_multiplier.insert(key, limit);
        }
        if row.amount <= limit {
            return false;
        }
        if self.rejected.insert(key)
            && let Some(observer) = &mut self.observer
        {
            let _ = observer.write((self.window.last_bucket_start_time(), key));
        }
        true
    }
}

/// Other users of the three IP tables, so that hashbrown's entry and insert
/// stay out of line as at 0x4ef76e0, 0x4ef7fb0 and 0x4ef8bb0 (the node calls
/// them from other paths too). A build device, not recovered code.
#[inline(never)]
fn company(b: &mut RateBuckets, key: IpAddr) -> bool {
    b.usage.entry(key).or_default().requests += 1;
    b.alerts.insert(key, 1);
    b.over_multiplier.insert(key, 2);
    b.rejected.insert(key)
}

fn main() {
    black_box(RateBuckets::charge as *const ());
    black_box(company as *const ());
}
