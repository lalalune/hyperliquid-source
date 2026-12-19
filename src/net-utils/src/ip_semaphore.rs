//! Node #115 two-level admission at 0x4770f40 and 0x47849c0.

use node115_base::{
    cadence::FlushGate, l1_map::L1Map,
    lock_id::{CodeLocation, LockId},
    time::{NaiveDateTime, Sample},
};
use std::{
    net::IpAddr,
    panic::Location,
    sync::Arc,
    time::Instant,
};

#[derive(Debug)]
#[repr(C)]
pub(crate) struct Pool {
    global: Arc<Semaphore>,
    per_ip_semaphore_map: PerIp,
}

impl Pool {
    // LockId::new records this caller in the lock identity (0x6496560).
    #[inline(never)]
    pub(crate) fn new(global_permits: usize, local: usize, name: &str) -> Self {
        Self {
            global: Arc::new(Semaphore::new(global_permits)),
            per_ip_semaphore_map: PerIp::new(Registry::new(local), format!("{name}_ip_semaphore")),
        }
    }

    // The public compatibility API also identifies which gate was empty.
    #[inline(always)]
    fn acquire<E>(&self, ip: &IpAddr, err: impl Fn(TryAcquireError, bool) -> E) -> Result<Pair, E> {
        let shared = self.global.clone();
        let global = shared.try_acquire_owned().map_err(|e| err(e, false))?;
        let ip_permit = self.per_ip_semaphore_map.try_acquire(ip);
        let local = ip_permit.map_err(|e| err(e, true))?;
        Ok((global, local))
    }

    #[cfg(feature = "tokio-permits")]
    #[inline(never)]
    pub(crate) fn try_acquire_owned(&self, ip: &IpAddr) -> Result<Pair, TryAcquireError> {
        self.acquire(ip, |e, _| e)
    }
}

#[cfg(not(feature = "tokio-permits"))]
mod packed;
#[cfg(not(feature = "tokio-permits"))]
use packed::{OwnedSemaphorePermit, Semaphore, TryAcquireError};
#[cfg(feature = "tokio-permits")]
use parking_lot::Mutex;
#[cfg(not(feature = "tokio-permits"))]
use std::sync::Mutex;
#[cfg(feature = "tokio-permits")]
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError};

pub const IP_SEMAPHORE_STATS_INTERVAL_SECS: f64 = 60.0;
/// Legacy name for the acquisition observer's secondary setting. No
/// comparison with a permit utilization ratio occurs at 0x47849c0.
pub const IP_SEMAPHORE_WARN_UTILIZATION: f64 = 0.8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemaphoreError {
    GlobalExhausted,
    IpExhausted,
    Closed,
}

/// Cloneable handle to one global pool and one registry.
#[derive(Clone, Debug)]
pub struct IpSemaphore(Arc<Pool>, Arc<str>);

/// Both fields release on drop, in global then local order.
#[derive(Debug)]
pub struct IpSemaphorePermit {
    _global: OwnedSemaphorePermit,
    _local: OwnedSemaphorePermit,
}

#[cfg(any(
    feature = "tokio-permits",
    feature = "tcp-reports",
    feature = "profiled-lock"
))]
#[path = "ip_semaphore/observer.rs"]
mod observer;
#[cfg(any(feature = "tcp-reports", feature = "profiled-lock"))]
pub(crate) use observer::Observer;
#[cfg(any(feature = "tokio-permits", feature = "profiled-lock"))]
#[path = "ip_semaphore/profile.rs"]
mod profile;
#[cfg(feature = "profiled-lock")]
pub(crate) use profile::Profile;

type Pair = (OwnedSemaphorePermit, OwnedSemaphorePermit);

impl IpSemaphore {
    pub fn new(name: impl Into<String>, global_permits: usize, per_ip_limit: usize) -> Self {
        let name = name.into();
        let pool = Pool::new(global_permits, per_ip_limit, &name);
        // Keep a borrowable label for this API outside the native pool.
        Self(Arc::new(pool), format!("{name}_ip_semaphore").into())
    }

    pub fn metric_name(&self) -> &str {
        &self.1
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Result<IpSemaphorePermit, SemaphoreError> {
        // Key the per-IP registry on the canonical spelling, as the rate
        // limiter does: an IPv4-mapped IPv6 client (`::ffff:203.0.113.7`)
        // is the same client as `203.0.113.7`, so keying on the raw
        // `IpAddr` would give it a second per-IP bucket and twice the
        // per-IP permit limit by alternating spellings.
        let ip = crate::rate_limiter::canonical_rate_limit_ip(ip);
        let (global, local) = self.0.acquire(&ip, |e, local| match e {
            TryAcquireError::Closed => SemaphoreError::Closed,
            TryAcquireError::NoPermits if local => SemaphoreError::IpExhausted,
            TryAcquireError::NoPermits => SemaphoreError::GlobalExhausted,
        })?;
        Ok(IpSemaphorePermit {
            _global: global,
            _local: local,
        })
    }

    /// Preserve the native two-way error and the two independent owned permits.
    #[cfg(feature = "tokio-permits")]
    pub fn try_acquire_owned(&self, ip: &IpAddr) -> Result<Pair, TryAcquireError> {
        let ip = crate::rate_limiter::canonical_rate_limit_ip(*ip);
        self.0.try_acquire_owned(&ip)
    }

    pub fn close(&self) {
        self.0.global.close();
    }

    pub fn global_available(&self) -> usize {
        self.0.global.available_permits()
    }

    pub fn ip_in_use(&self, ip: IpAddr) -> usize {
        let ip = crate::rate_limiter::canonical_rate_limit_ip(ip);
        let state = self.0.per_ip_semaphore_map.lock_registry();
        state
            .map
            .get(&ip)
            .map_or(0, |s| state.limit - s.available_permits())
    }
}

#[derive(Debug)]
#[repr(C)]
struct PerIp {
    state: Mutex<Registry>,
    lock: LockId,
    #[cfg(feature = "tokio-permits")]
    profile: profile::Profile,
}

impl PerIp {
    #[inline]
    #[track_caller]
    fn new(registry: Registry, name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            state: Mutex::new(registry),
            #[cfg(not(feature = "tokio-permits"))]
            lock: LockId::new(name),
            #[cfg(feature = "tokio-permits")]
            lock: LockId::new(name.clone()),
            // The label survives the capture allocation at 0x4771349.
            // The observer owns a separate unwind slot until the mutex takes it.
            #[cfg(feature = "tokio-permits")]
            profile: match &format!("profiled_mutex/{name}/acquire_all") {
                label => {
                    let acquire = {
                        let raw = observer::Observer::new(false, label, 1.0);
                        raw.sampled(IP_SEMAPHORE_WARN_UTILIZATION)
                    };
                    profile::Profile {
                        compute: profile::Profile::compute(name),
                        acquire: Mutex::new(acquire),
                        sites: Mutex::default(),
                        sample_timing: true,
                    }
                }
            },
        }
    }

    fn lock_registry(&self) -> RegistryGuard<'_> {
        registry_guard(&self.state)
    }

    #[inline]
    #[track_caller]
    fn try_acquire(&self, ip: &IpAddr) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        let location = Location::caller();
        let site = code_location(location);
        LockSite(&self.lock).run(
            Request {
                registry: self,
                ip,
                site: &site,
            },
            false,
        )
    }

    // The guard is consumed by the operation. Unwinding before the handoff
    // reaches 0x4784caf. Unwinding inside the operation reaches 0x4784cd0.
    #[inline(always)]
    fn measure<R>(
        mutex: &Mutex<Registry>,
        mut clock: impl FnMut() -> Instant,
        acquire: impl FnOnce(RegistryGuard<'_>) -> R,
    ) -> (R, f64, f64) {
        let start = clock();
        let state = registry_guard(mutex);
        let acquired = clock();
        let wait = elapsed(start, acquired);
        let result = acquire(state);
        let held = elapsed(acquired, clock());
        (result, wait, held)
    }

    // #115 records wait and hold times, then samples after unlocking.
    // The admission caller consumes only the result.
    #[inline(never)]
    fn timed_acquire<R>(
        #[cfg(feature = "tokio-permits")] profile: &profile::Profile,
        mutex: &Mutex<Registry>,
        acquire: impl FnOnce(RegistryGuard<'_>) -> R,
        // Both paths pass this location in R8. No use survives in this body.
        _site: CodeLocation,
        _allow_sample: bool,
        #[cfg(feature = "tokio-permits")] draw: impl FnOnce(std::num::NonZeroUsize) -> bool,
    ) -> (R, f64, f64) {
        // Only the result exists on a clock failure. The complete tuple
        // owns the permit during sampling (0x4784ca8 and 0x4784c93).
        let measured = Self::measure(mutex, Instant::now, acquire);
        #[cfg(feature = "tokio-permits")]
        return profile.finish_sample(_allow_sample, draw, measured);
        #[cfg(not(feature = "tokio-permits"))]
        measured
    }
}

#[cfg(feature = "tokio-permits")]
type RegistryGuard<'a> = parking_lot::MutexGuard<'a, Registry>;
#[cfg(not(feature = "tokio-permits"))]
type RegistryGuard<'a> = std::sync::MutexGuard<'a, Registry>;

fn registry_guard(mutex: &Mutex<Registry>) -> RegistryGuard<'_> {
    #[cfg(feature = "tokio-permits")]
    {
        mutex.lock()
    }
    #[cfg(not(feature = "tokio-permits"))]
    {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(any(feature = "tokio-permits", feature = "profiled-lock"))]
impl profile::Profile {
    pub(crate) fn finish_sample<T>(
        &self,
        allow: bool,
        draw: impl FnOnce(std::num::NonZeroUsize) -> bool,
        timed: T,
    ) -> T {
        if allow && self.sample_timing {
            // At 0x4784c35 the RNG advances even though the return is ignored.
            let _ = draw(std::num::NonZeroUsize::new(50).unwrap());
        }
        timed
    }
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

#[derive(Debug)]
#[repr(C)]
struct Registry {
    map: L1Map<IpAddr, Arc<Semaphore>>,
    limit: usize,
    cadence: FlushGate,
}

impl Registry {
    fn new(limit: usize) -> Self {
        Self {
            map: L1Map::new(),
            limit,
            cadence: FlushGate::with_interval(IP_SEMAPHORE_STATS_INTERVAL_SECS).unwrap(),
        }
    }

    #[cfg(test)]
    fn acquire(&mut self, ip: &IpAddr) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        self.acquire_with_clock(ip, utc_now)
    }

    fn acquire_with_clock(
        &mut self,
        ip: &IpAddr,
        now: impl FnOnce() -> NaiveDateTime,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        if self.cadence.tick(&now()) {
            prune(&mut self.map, |_, s| s.available_permits() != self.limit);
        }
        local_semaphore(self.map.entry(*ip), &self.limit)
            .clone()
            .try_acquire_owned()
    }
}

// 0x476fb90 reads the borrowed limit only on a vacant entry.
#[inline(never)]
pub(crate) fn local_semaphore<'a>(
    entry: node115_base::l1_map::Entry<'a, IpAddr, Arc<Semaphore>>,
    limit: &usize,
) -> &'a mut Arc<Semaphore> {
    use node115_base::l1_map::Entry;
    match entry {
        Entry::Occupied(e) => e.into_mut(),
        Entry::Vacant(e) => {
            let slot = Arc::new(Semaphore::new(*limit));
            e.insert(slot)
        }
    }
}

// 0x476c260 borrows one predicate for the ring and passes it to
// the tree's extraction iterator. A full semaphore is the only idle case.
#[inline(never)]
fn prune(
    map: &mut L1Map<IpAddr, Arc<Semaphore>>,
    mut keep: impl FnMut(&IpAddr, &mut Arc<Semaphore>) -> bool,
) {
    match map {
        L1Map::Small(m) => m.retain_mut(|(k, v)| keep(k, v)),
        L1Map::Large(m) => m.retain(keep),
    }
    demote(map, 32);
}

// Both exits recheck the representation and its length before lookup.
#[inline]
fn demote(map: &mut L1Map<IpAddr, Arc<Semaphore>>, minimum: usize) {
    if let L1Map::Large(m) = map
        && m.len() < minimum
    {
        *map = L1Map::Small(std::mem::take(m).into_iter().collect());
    }
}

// The UTC gate and the RNG draw are shared calls through two separate
// slots (0x64e0008 and 0x64e1028). Keep their callers independent.
pub(crate) mod timing {
    // 0x1562120 uses the remainder of a full-width thread-local draw.
    #[cfg(any(
        feature = "tokio-permits",
        feature = "tcp-reports",
        feature = "profiled-lock"
    ))]
    #[inline(never)]
    pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
        rand::random::<usize>() % divisor.get() == 0
    }
}
#[cfg(any(
    feature = "tokio-permits",
    feature = "tcp-reports",
    feature = "profiled-lock"
))]
pub(crate) use timing::sample_one_in;

// 0x154ce40 compares a UTC timestamp strictly against the previous deadline.
// Overflow selects the ordinary final second at 0x4679d0 for comparison.
#[derive(Debug)]
pub(crate) struct Cadence {
    interval: f64,
    last: Option<Sample>,
}

impl Cadence {
    pub(crate) fn new(interval: f64) -> Self {
        Self {
            interval,
            last: None,
        }
    }

    // The current sample and the interval are read at 0x154ce5f..0x154ce72,
    // ahead of the previous sample at 0x154ce76.
    #[inline(never)]
    pub(crate) fn tick(&mut self, now: Sample) -> bool {
        let due = match self.last {
            None => true,
            // A clock step backwards leaves `last` in the future, so the
            // deadline comparison stays false until wall time catches up
            // and the periodic check stalls for the whole step. Treat a
            // sample earlier than the stored one as due and re-anchor.
            Some(last) => now < last || passed(now, self.interval, last),
        };
        if due {
            self.last = Some(now);
        }
        due
    }
}

#[inline(always)]
fn passed(now: Sample, interval: f64, previous: Sample) -> bool {
    previous + interval < now
}

fn code_location(location: &Location<'static>) -> CodeLocation {
    CodeLocation {
        fln: location.file(),
        line: location.line(),
    }
}

// The #115 registry starts with detection disabled at 0x154c700.
pub(crate) struct LockSite<'a>(&'a LockId);

pub(crate) struct Request<'a> {
    registry: &'a PerIp,
    ip: &'a IpAddr,
    site: &'a CodeLocation,
}

impl Request<'_> {
    #[inline(always)]
    fn acquire(&self) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        PerIp::timed_acquire(
            #[cfg(feature = "tokio-permits")]
            &self.registry.profile,
            &self.registry.state,
            |mut guard| guard.acquire_with_clock(self.ip, utc_now),
            *self.site,
            true,
            #[cfg(feature = "tokio-permits")]
            sample_one_in,
        )
        .0
    }
}

impl LockSite<'_> {
    #[track_caller]
    pub(crate) fn run(
        self,
        request: Request<'_>,
        skip_worker_check: bool,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        // At 0x4774caf the stack entry returns only a pop guard.
        // Release any order diagnostics before testing the worker slot.
        self.0
            .worker_scope(|| request.acquire(), skip_worker_check, on_rayon_worker)
    }
}

// The packed permit model has no Rayon runtime. Only the native permit
// feature includes the worker-index branch at 0x4774cc2.
#[inline(always)]
fn on_rayon_worker() -> bool {
    #[cfg(feature = "tokio-permits")]
    {
        rayon_core::current_thread_index().is_some()
    }
    #[cfg(not(feature = "tokio-permits"))]
    {
        false
    }
}

#[cfg(not(test))]
use node115_base::time::utc_now;
#[cfg(test)]
use tests::utc_now;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod cadence_tests;

#[cfg(test)]
mod lock_tests;

#[cfg(all(test, feature = "tokio-permits"))]
#[test]
fn pool_has_native_profile_and_sampling_flag() {
    use std::mem::offset_of;
    assert_eq!(offset_of!(Pool, per_ip_semaphore_map), 8);
    assert_eq!(offset_of!(PerIp, lock) + 8, 0x50);
    assert_eq!(offset_of!(PerIp, profile.sample_timing) + 8, 0x318);
    assert_eq!(size_of::<Pool>(), 0x320);
}

#[cfg(test)]
mod canonical_ip_tests {
    use super::*;

    #[test]
    fn ipv4_mapped_spelling_shares_the_per_ip_bucket() {
        let sem = IpSemaphore::new("test", 10, 1);
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let _permit = sem.try_acquire(v4).unwrap();
        assert_eq!(
            sem.try_acquire(mapped).unwrap_err(),
            SemaphoreError::IpExhausted
        );
        assert_eq!(sem.ip_in_use(mapped), 1);
    }
}
