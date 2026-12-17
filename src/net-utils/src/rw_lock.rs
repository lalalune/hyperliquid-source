//! Node #115 net_utils/src/rw_lock.rs. Observer inputs and the optional
//! writer-overlap report belong to different parts of the lock state.

#[cfg(feature = "profiled-lock")]
pub mod minute;
#[cfg(feature = "profiled-lock")]
mod profiles;

use crate::ip_semaphore::Cadence;
use node115_base::{
    l1_map::L1Map,
    lock_id::CodeLocation,
    time::{NaiveDateTime, Sample, utc_now},
};
use std::{
    collections::HashMap,
    fmt,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

#[cfg(feature = "profiled-lock")]
use parking_lot::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
#[cfg(not(feature = "profiled-lock"))]
use std::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// The two overrides in the slow driver's maps at 0x5649708 and 0x5649796
/// apply only to compute_write/spawn_slow_abci_driver_apply_block.
pub const SLOW_WRITE_THRESHOLD_MS: u64 = 50;
pub const CRITICAL_WRITE_THRESHOLD_MS: u64 = 350;
const APPLY_BLOCK: &str = "compute_write/spawn_slow_abci_driver_apply_block";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Read => "read",
            Self::Write => "write",
        };
        write!(f, "{name}")
    }
}

/// Parameters passed to the shared observer constructor before runtime scaling.
#[derive(Debug, PartialEq)]
pub struct Observer {
    pub name: String,
    pub primary: f64,
    pub secondary: Option<f64>,
}

type Limits = L1Map<&'static str, f64>;

/// The 0x60-byte factory behind the table at 0x64965c8. Lookup keys omit
/// the lock prefix. Each map can independently override its own default.
#[derive(Debug, Clone)]
pub struct Rules {
    name: String,
    primary: Option<Limits>,
    secondary: Option<Limits>,
    access: Access,
}

impl Rules {
    pub fn new(
        name: String,
        access: Access,
        primary: Option<Limits>,
        secondary: Option<Limits>,
    ) -> Self {
        Self {
            name,
            primary,
            secondary,
            access,
        }
    }

    pub fn slow_abci(name: String, access: Access) -> Self {
        let mut primary = Limits::new();
        let mut secondary = Limits::new();
        primary.insert(APPLY_BLOCK, SLOW_WRITE_THRESHOLD_MS as f64 / 1000.);
        secondary.insert(APPLY_BLOCK, CRITICAL_WRITE_THRESHOLD_MS as f64 / 1000.);
        Self::new(name, access, Some(primary), Some(secondary))
    }

    pub fn acquire(&self) -> Observer {
        Observer {
            name: format!("profiled_rw_lock/{}/acquire_{}_all", self.name, self.access),
            primary: 0.025,
            secondary: (self.access == Access::Write).then_some(0.25),
        }
    }

    pub fn compute(&self, action: &str) -> Observer {
        let key = format!("compute_{}/{action}", self.access);
        let lookup = |limits: &Option<Limits>| limits.as_ref()?.get(&key.as_str()).copied();
        let primary = lookup(&self.primary).unwrap_or(0.02);
        let secondary = lookup(&self.secondary).unwrap_or(match self.access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        });
        Observer {
            name: format!("profiled_rw_lock/{}/{key}", self.name),
            primary,
            secondary: Some(secondary),
        }
    }
}

/// The 24-byte key compared at 0x476f336..0x476f3a5.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReadSite {
    Caller(CodeLocation),
    Named(&'static str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WriterDelay {
    pub count: u64,
    pub total_seconds: f64,
    pub max_seconds: f64,
}

impl WriterDelay {
    // 0x4771f70..0x4772146: saturating count, positive-infinite cap at u64::MAX
    // as f64, non-finite/negative sums sanitized to 0.0, and single-instruction
    // maxsd selection for max_seconds.
    fn add(&mut self, seconds: f64) {
        self.count = self.count.saturating_add(1);
        let sum = self.total_seconds + seconds;
        self.total_seconds = if sum.is_infinite() && sum.is_sign_positive() {
            u64::MAX as f64
        } else if sum.is_finite() && sum >= 0.0 {
            sum
        } else {
            0.0
        };
        self.max_seconds = if self.max_seconds > seconds {
            self.max_seconds
        } else {
            seconds
        };
    }
}

pub type Delays = HashMap<ReadSite, WriterDelay>;

/// Render the typed drain returned by `compute_write` into sorted, unique rows.
/// Both #115 sort paths (0x476bf18) preserve ties. Collapse (0x477c6b0)
/// keeps the last drained payload for each name. Map order is not chronological.
pub fn delay_report(
    drained: impl IntoIterator<Item = (ReadSite, WriterDelay)>,
) -> Vec<(String, WriterDelay)> {
    let mut rows: Vec<_> = drained
        .into_iter()
        .map(|(site, delay)| (site.report_key(), delay))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    collapse_report_runs(&mut rows);
    rows
}

fn collapse_report_runs(rows: &mut Vec<(String, WriterDelay)>) {
    // 0x477c6b0 swaps the entire incoming row into the retained slot.
    rows.dedup_by(|incoming, retained| {
        if incoming.0 != retained.0 {
            return false;
        }
        std::mem::swap(incoming, retained);
        true
    });
}

#[derive(Debug)]
struct Samples {
    by_reader: Delays,
    cadence: Cadence,
}

impl Samples {
    fn take_due(&mut self, now: &NaiveDateTime) -> Option<Delays> {
        // 0x47718cf advances the cadence even on an empty map.
        if self.cadence.tick(Sample(*now)) && !self.by_reader.is_empty() {
            Some(std::mem::take(&mut self.by_reader))
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct Tracking {
    origin: Instant,
    writer: AtomicU64,
    samples: Mutex<Samples>,
}

fn nanos(elapsed: Duration) -> u64 {
    elapsed.as_nanos().try_into().unwrap_or(u64::MAX)
}

fn overlap(reader: u64, writer: u64, end: u64) -> f64 {
    end.saturating_sub(reader.max(writer)) as f64 / 1e9
}

impl Tracking {
    fn now(&self) -> u64 {
        nanos(self.origin.elapsed())
    }

    fn lock_samples(&self) -> impl std::ops::DerefMut<Target = Samples> + '_ {
        #[cfg(feature = "profiled-lock")]
        return self.samples.lock();
        #[cfg(not(feature = "profiled-lock"))]
        self.samples.lock().unwrap()
    }
}

#[derive(Debug)]
pub struct ProfiledRwLock<T> {
    name: String,
    inner: RwLock<T>,
    tracking: Option<Tracking>,
    #[cfg(feature = "profiled-lock")]
    minute: minute::MinuteCounter,
    #[cfg(feature = "profiled-lock")]
    profiles: profiles::Profiles,
    read_acquisitions: AtomicU64,
    write_acquisitions: AtomicU64,
    blocked_writers: AtomicU64,
}

impl<T> ProfiledRwLock<T> {
    /// Both observed ABCI constructors put the disabled sentinel at +0x128.
    pub fn new(name: impl Into<String>, value: T) -> Self {
        let name = name.into();
        #[cfg(feature = "profiled-lock")]
        let profiles = profiles::Profiles::new(&name, None, None, true);
        Self::from_parts(
            name,
            value,
            #[cfg(feature = "profiled-lock")]
            profiles,
        )
    }

    /// Convert just the write profile to unweighted measurements. The read
    /// profile and the shared enable flag survive the move at 0x567bb70.
    #[cfg(feature = "profiled-lock")]
    pub fn without_write_sampling(mut self) -> Self {
        self.profiles = self.profiles.without_write_sampling();
        self
    }

    /// Both maps use the complete compute key. The enable byte is captured
    /// once by the constructor (0x5649864), separately from either profile.
    #[cfg(feature = "profiled-lock")]
    pub fn with_thresholds(
        name: impl Into<String>,
        value: T,
        primary: Option<Limits>,
        secondary: Option<Limits>,
        sample_timing: bool,
    ) -> Self {
        let name = name.into();
        let profiles = profiles::Profiles::new(&name, primary, secondary, sample_timing);
        Self::from_parts(name, value, profiles)
    }

    fn from_parts(
        name: String,
        value: T,
        #[cfg(feature = "profiled-lock")] profiles: profiles::Profiles,
    ) -> Self {
        Self {
            name: format!("profiled_rw_lock/{name}"),
            #[cfg(feature = "profiled-lock")]
            profiles,
            inner: RwLock::new(value),
            tracking: None,
            #[cfg(feature = "profiled-lock")]
            minute: minute::MinuteCounter::default(),
            read_acquisitions: AtomicU64::new(0),
            write_acquisitions: AtomicU64::new(0),
            blocked_writers: AtomicU64::new(0),
        }
    }

    /// Select the path with an active time origin. The caller supplies
    /// the reporting period since the enabled constructor is unresolved.
    pub fn with_tracking(name: impl Into<String>, value: T, period: Duration) -> Self {
        let mut lock = Self::new(name, value);
        lock.tracking = Some(Tracking {
            origin: Instant::now(),
            writer: AtomicU64::new(0),
            samples: Mutex::new(Samples {
                by_reader: HashMap::new(),
                cadence: Cadence::new(period.as_secs_f64()),
            }),
        });
        lock
    }

    pub fn metric_name(&self) -> &str {
        &self.name
    }

    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        let guard = self.inner.read();
        #[cfg(not(feature = "profiled-lock"))]
        let guard = guard.expect("ProfiledRwLock poisoned on read");
        self.read_acquisitions.fetch_add(1, Ordering::Relaxed);
        guard
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        if let Some(t) = &self.tracking {
            // 0x4fcad22 publishes a single nonzero stamp even at epoch zero.
            t.writer.swap(t.now().max(1), Ordering::SeqCst);
        }
        let guard = self.inner.write();
        if let Some(t) = &self.tracking {
            t.writer.swap(0, Ordering::SeqCst);
        }
        #[cfg(not(feature = "profiled-lock"))]
        let guard = guard.expect("ProfiledRwLock poisoned on write");
        self.write_acquisitions.fetch_add(1, Ordering::Relaxed);
        guard
    }

    /// Measure only the part of the read that overlaps a waiting writer.
    pub fn compute_read<R>(&self, site: ReadSite, read: impl FnOnce(&T) -> R) -> R {
        let guard = self.read();
        let Some(t) = &self.tracking else {
            let result = read(&guard);
            drop(guard);
            #[cfg(feature = "profiled-lock")]
            self.profiles
                .finish(Access::Read, crate::ip_semaphore::sample_one_in);
            #[cfg(feature = "profiled-lock")]
            self.minute.increment();
            return result;
        };
        let start = t.now();
        let result = read(&guard);
        // 0x4fc0486 samples while shared, then 0x4fc059b releases the
        // read guard before 0x4fc0704 takes the reporting mutex.
        let writer = t.writer.load(Ordering::SeqCst);
        let delay = (writer != 0).then(|| overlap(start, writer, t.now()));
        drop(guard);
        #[cfg(feature = "profiled-lock")]
        self.profiles
            .finish(Access::Read, crate::ip_semaphore::sample_one_in);
        if let Some(delay) = delay {
            t.lock_samples()
                .by_reader
                .entry(site)
                .or_default()
                .add(delay);
            self.blocked_writers.fetch_add(1, Ordering::Relaxed);
        }
        #[cfg(feature = "profiled-lock")]
        self.minute.increment();
        result
    }

    /// Return the drained report to the caller after releasing the writer.
    pub fn compute_write<R>(&self, write: impl FnOnce(&mut T) -> R) -> (R, Option<Delays>) {
        let result = write(&mut self.write());
        #[cfg(feature = "profiled-lock")]
        self.profiles
            .finish(Access::Write, crate::ip_semaphore::sample_one_in);
        let report = self
            .tracking
            .as_ref()
            .and_then(|t| t.lock_samples().take_due(&utc_now()));
        #[cfg(feature = "profiled-lock")]
        self.minute.increment();
        (result, report)
    }

    #[cfg(feature = "profiled-lock")]
    pub fn minute_count(&self) -> u64 {
        self.minute.count()
    }

    pub fn read_count(&self) -> u64 {
        self.read_acquisitions.load(Ordering::Relaxed)
    }

    pub fn write_count(&self) -> u64 {
        self.write_acquisitions.load(Ordering::Relaxed)
    }

    /// Local lifetime count of reads that observed a waiting writer.
    pub fn blocked_writer_count(&self) -> u64 {
        self.blocked_writers.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests;

impl ReadSite {
    /// Owned key for the drained delay report. Distinct sites can render alike,
    /// so keep the original site as the accumulator key.
    pub fn report_key(self) -> String {
        // 0x477cc06 and 0x477cf4b format only the caller variant.
        match self {
            Self::Caller(CodeLocation { fln, line }) => format!("{fln}:{line}").replace('/', ":"),
            Self::Named(name) => name.to_owned(),
        }
    }
}
