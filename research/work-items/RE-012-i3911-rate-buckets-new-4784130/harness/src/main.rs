#![forbid(unsafe_code)]
//! Clean-room reconstruction of Linux x86-64 node #115 `RateBuckets::ip` at
//! `0x4784130..0x4784747` (`1,559` bytes, `transport`, Refs `#3911`).

use net_utils::rate_config::{MultiplierStore, TrackedMultiplier};
use net_utils::rate_limiter::{AlertConfig, Usage};
use node115_base::daily_liner::DailyLiner;
use node115_base::time::NaiveDateTime;
use report::Window;
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::{fmt, net::IpAddr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stateless stand-in store; the tracker open body at 0x477dea0 is a boundary.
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
}

type Source = TrackedMultiplier<Store>;

/// Declared in `#115` store order (`0x4784455..0x478457f`); rustc's default
/// layout matches every offset from `RE-012-node115-rate-charge`.
pub struct RateBuckets {
    usage: HashMap<IpAddr, Usage>,
    window: Window,
    exempt: fn(IpAddr) -> bool,
    over_multiplier: HashMap<IpAddr, u64>,
    name: String,
    source: Option<Source>,
    rejected: HashSet<IpAddr>,
    observer: Option<DailyLiner>,
    alert: Option<AlertConfig>,
    alerts: HashMap<IpAddr, u64>,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Option<Source>>() == 0x50);
    assert!(size_of::<Option<DailyLiner>>() == 0xb0);
    assert!(size_of::<RateBuckets>() == 0x200);
    assert!(offset_of!(RateBuckets, alert) == 0);
    assert!(offset_of!(RateBuckets, name) == 0x10);
    assert!(offset_of!(RateBuckets, source) == 0x28);
    assert!(offset_of!(RateBuckets, observer) == 0x78);
    assert!(offset_of!(RateBuckets, usage) == 0x128);
    assert!(offset_of!(RateBuckets, window) == 0x158);
    assert!(offset_of!(RateBuckets, exempt) == 0x168);
    assert!(offset_of!(RateBuckets, over_multiplier) == 0x170);
    assert!(offset_of!(RateBuckets, rejected) == 0x1a0);
    assert!(offset_of!(RateBuckets, alerts) == 0x1d0);
};

/// 0x477dea0 receives one 32-byte argument (path + create flag 1) plus Location.
pub struct Spec {
    path: String,
    create: bool,
}

#[inline(never)]
#[track_caller]
fn open_tracker(spec: Spec) -> Source {
    black_box((spec.create, std::panic::Location::caller()));
    TrackedMultiplier::open(spec.path, Store)
}

fn hourly_liner(name: &String) -> DailyLiner {
    report::into_hourly(report::open_liner(&format!("rate_limited_ips/{}", *name)))
}

const PREFIX: &str = "";
const CONFIG: &str = "ip_rate_limiter_alert_config";

fn alert_config_path() -> String {
    format!(
        "{}/file_mod_time_tracker/{}{}.json",
        report::SETTINGS.home,
        PREFIX,
        CONFIG
    )
}

impl RateBuckets {
    #[inline(never)]
    pub fn ip(seconds: NonZeroU64, name: String) -> Self {
        let observer = Some(hourly_liner(&name));
        Self {
            usage: HashMap::new(),
            window: Window::new(seconds.get()),
            exempt: |_| false,
            over_multiplier: HashMap::new(),
            name,
            source: Some(open_tracker(Spec {
                path: alert_config_path(),
                create: true,
            })),
            rejected: HashSet::new(),
            observer,
            alert: None,
            alerts: HashMap::new(),
        }
    }
}

/// Second owner of a bare DailyLiner so `drop_in_place::<DailyLiner>` stays out of line.
#[inline(never)]
fn company(liner: DailyLiner) {
    black_box(&liner);
}

/// Second caller of `open_tracker` so `Location` stays an explicit argument.
#[inline(never)]
fn company_open(path: String) -> Option<Source> {
    Some(open_tracker(Spec {
        path,
        create: false,
    }))
}

fn main() {
    black_box(RateBuckets::ip as *const ());
    black_box(company as *const ());
    black_box(company_open as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_caps_at_two_days_and_divides_one_year_ms() {
        let w1 = Window::new(1);
        assert_eq!(w1.bucket_millis.get(), 1_000);
        assert_eq!(w1.last_bucket, 31_536_000);

        let w60 = Window::new(60);
        assert_eq!(w60.bucket_millis.get(), 60_000);
        assert_eq!(w60.last_bucket, 525_600);

        let wcap = Window::new(1_000_000);
        assert_eq!(wcap.bucket_millis.get(), 0x2a300 * 1_000);
        assert_eq!(wcap.last_bucket, 0x757b12c00 / (0x2a300 * 1_000));
    }

    #[test]
    #[should_panic]
    fn window_rejects_zero_seconds() {
        let _ = Window::new(0);
    }

    #[test]
    fn rate_buckets_layout_matches_node115() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<RateBuckets>(), 0x200);
        assert_eq!(offset_of!(RateBuckets, alert), 0x0);
        assert_eq!(offset_of!(RateBuckets, name), 0x10);
        assert_eq!(offset_of!(RateBuckets, source), 0x28);
        assert_eq!(offset_of!(RateBuckets, observer), 0x78);
        assert_eq!(offset_of!(RateBuckets, usage), 0x128);
        assert_eq!(offset_of!(RateBuckets, window), 0x158);
        assert_eq!(offset_of!(RateBuckets, exempt), 0x168);
        assert_eq!(offset_of!(RateBuckets, over_multiplier), 0x170);
        assert_eq!(offset_of!(RateBuckets, rejected), 0x1a0);
        assert_eq!(offset_of!(RateBuckets, alerts), 0x1d0);
    }
}
