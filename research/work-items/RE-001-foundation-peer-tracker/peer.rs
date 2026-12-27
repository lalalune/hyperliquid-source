//! Peer admission counter at 0x595ec00. The inlined source read uses
//! the same generic file tracker as the IP charge operation.
use node115_base::time::NaiveDateTime;
use parking_lot::Mutex;
use report::Key20;
use report::Period;
use report::{AlertConfig, Usage};
use std::collections::BTreeSet;
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Output {
    // Only the ownership niche and total size are used here.
    owner: Vec<u8>,
    unresolved: [u8; 152],
}

impl Output {
    #[inline(never)]
    fn write(&mut self, record: (NaiveDateTime, Key20)) -> NaiveDateTime {
        black_box((&mut *self, record));
        report::boundary(report::OBSERVE);
        #[cfg(test)]
        tests::observer_event();
        NaiveDateTime::default()
    }
}

type Source = base::FileModTimeTracker<u64>;

#[repr(C)]
pub struct RateBuckets {
    alert: Option<AlertConfig>,
    name: String,
    source: Option<Source>,
    observer: Option<Output>,
    usage: HashMap<Key20, Usage>,
    window: Period,
    exempt: fn(Key20) -> bool,
    over_multiplier: HashMap<Key20, u64>,
    rejected: HashSet<Key20>,
    alerts: HashMap<Key20, u64>,
}

const _: () = {
    assert!(std::mem::size_of::<Option<Source>>() == 0x50);
    assert!(std::mem::size_of::<Option<Output>>() == 0xb0);
    assert!(std::mem::size_of::<RateBuckets>() == 0x200);
};

impl RateBuckets {
    #[inline]
    fn charge(&mut self, key: Key20, amount: u64, limit: u64) -> bool {
        if (self.exempt)(key) {
            return false;
        }
        let row = self.usage.entry(key).or_default();
        // As in the IP charge, the overflow arm retains both selects.
        let (sum, overflow) = row.amount.overflowing_add(amount);
        row.amount = if overflow {
            row.amount.saturating_add(amount)
        } else {
            sum
        };
        // The signed conversion appears only in the floating threshold.
        if let Some(config) = self.alert
            && row.amount as f64 > (limit as i64) as f64 * config.bucket_limit_mult_threshold
        {
            self.alerts.insert(key, limit);
        }
        row.requests = row.requests.saturating_add(1);
        if let Some(source) = &self.source
            && row.amount > limit.saturating_mul(*source.value())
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

// Keep map and set inserts as shared calls in the probe.
#[inline(never)]
fn company(b: &mut RateBuckets, key: Key20) -> bool {
    b.alerts.insert(key, 1);
    b.over_multiplier.insert(key, 2);
    b.rejected.insert(key)
}

#[repr(C)]
struct Exemptions {
    opaque: [usize; 2],
    keys: BTreeSet<Key20>,
}

#[repr(C)]
struct Decision<'a> {
    name: &'a str,
    threshold: f64,
    secondary: f64,
    due: bool,
}

const _: () = {
    assert!(std::mem::offset_of!(Decision, name) == 0);
    assert!(std::mem::offset_of!(Decision, threshold) == 16);
    assert!(std::mem::offset_of!(Decision, secondary) == 24);
    assert!(std::mem::offset_of!(Decision, due) == 32);
};

// Keep both fields and the decision live across the out-of-line call.
// Timed work and subsequent observer behavior have separate witnesses.
#[inline(never)]
fn reset_counters(guard: Decision, buckets: &mut RateBuckets) {
    black_box((guard, buckets));
    report::boundary(report::RESET);
    #[cfg(test)]
    tests::reset_event();
}

#[inline(never)]
fn peer_check(
    group: &Exemptions,
    counters: &Mutex<RateBuckets>,
    key: Key20,
    amount: u64,
    budget: u64,
    now: &NaiveDateTime,
) -> bool {
    if group.keys.contains(&key) {
        return false;
    }
    #[cfg(not(no_minimum))]
    let amount = amount.max(1);
    let mut buckets = counters.lock();
    let b = &mut *buckets;
    let due = b.window.advance(now);
    reset_counters(
        Decision {
            name: "reset_counters",
            threshold: if cfg!(wrong_threshold) { 0.02 } else { 0.01 },
            secondary: 0.05,
            due,
        },
        b,
    );
    b.charge(key, amount, budget.wrapping_mul(10))
}

// Keep the two observed budget classes at ordinary call sites.
#[inline(never)]
fn listener(
    group: &Exemptions,
    counters: &Mutex<RateBuckets>,
    key: Key20,
    amount: u64,
    fast: bool,
    now: &NaiveDateTime,
) -> bool {
    if fast {
        peer_check(group, counters, key, amount, 10_000, now)
    } else {
        peer_check(group, counters, key, amount, 1_000_000, now)
    }
}

fn main() {
    black_box(peer_check as *const ());
    black_box(report::extra as *const ());
    black_box(listener as *const ());
    black_box(company as *const ());
}

#[cfg(test)]
mod tests;
