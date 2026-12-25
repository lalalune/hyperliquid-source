//! #115 constructor of the IP RateBuckets at 0x4784130 (1,559 bytes). It is
//! reached only through the data slot at 0x64e7360. The owner is restated with
//! the repr(C) layout of research/work-items/RE-012-node115-rate-charge, with
//! the observer as the repository DailyLiner (0xb0 bytes) and the source as the
//! repository TrackedMultiplier (0x50 bytes). Nothing here is executed.
use net_utils::rate_config::{MultiplierStore, TrackedMultiplier};
use net_utils::rate_limiter::{AlertConfig, Usage};
use node115_base::daily_liner::DailyLiner;
use node115_base::time::NaiveDateTime;
use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use report::Window;
use std::num::NonZeroU64;
use std::{fmt, net::IpAddr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stateless stand-in store; the tracker body at 0x477dea0 is not compared.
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

/// Declared in the order #115 stores the fields (0x4784455..0x478457f). With
/// the default layout rustc places the four fields with large niches first
/// and keeps the others in this order, which gives the offsets of the
/// charge packet (asserted below).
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

/// 0x477dea0 receives one 32-byte argument: the path and a flag set to 1,
/// plus the caller Location at 0x6497640.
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

/// The per-limiter hourly stream under rate_limited_ips/.
fn hourly_liner(name: &String) -> DailyLiner {
    report::into_hourly(report::open_liner(&format!("rate_limited_ips/{}", *name)))
}

const PREFIX: &str = "";
const CONFIG: &str = "ip_rate_limiter_alert_config";

fn alert_config_path() -> String {
    format!("{}/file_mod_time_tracker/{}{}.json", report::SETTINGS.home, PREFIX, CONFIG)
}

impl RateBuckets {
    #[inline(never)]
    pub fn ip(seconds: NonZeroU64, name: String) -> Self {
        let observer = Some(hourly_liner(&name));
        Self {
            usage: HashMap::new(),
            window: Window::new(seconds),
            exempt: |_| false,
            over_multiplier: HashMap::new(),
            name,
            source: Some(open_tracker(Spec { path: alert_config_path(), create: true })),
            rejected: HashSet::new(),
            observer,
            alert: None,
            alerts: HashMap::new(),
        }
    }
}

/// Another owner of a bare DailyLiner, so that drop_in_place::<DailyLiner>
/// stays out of line (0x4783970) and only the Option test is inlined, as in
/// the cleanup at 0x4784644. A build device, not recovered code.
#[inline(never)]
fn company(liner: DailyLiner) {
    black_box(&liner);
}

/// A second caller of the tracker open with its own Location, so that the
/// Location stays an argument (rdx at 0x478433d) instead of being propagated
/// into a single call site. A build device, not recovered code.
#[inline(never)]
fn company_open(path: String) -> Option<Source> {
    Some(open_tracker(Spec { path, create: false }))
}

fn main() {
    black_box(RateBuckets::ip as *const ());
    black_box(company as *const ());
    black_box(company_open as *const ());
}
