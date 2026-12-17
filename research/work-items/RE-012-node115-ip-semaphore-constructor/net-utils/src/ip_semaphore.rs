//! Node #115 two-level admission at 0x4770f40 and 0x47849c0.
//!
//! The node records its per-address attempt as `ip_semaphore.rs:37:51`. Keep
//! that call on line 37 below, because the lock profile and the deadlock
//! witness both report it. Registry pruning is gated by FlushGate (0x154ce40).

use node115_base::{
    cadence::FlushGate,
    l1_map::{Entry, L1Map},
    lock_id::{CodeLocation, LockId},
    time::{NaiveDateTime, Sample, utc_now},
};
use std::{net::IpAddr, panic::Location, sync::Arc, time::Instant};

type Pair = (OwnedSemaphorePermit, OwnedSemaphorePermit);

#[derive(Debug)]
#[repr(C)]
pub(crate) struct Pool {
    global: Arc<Semaphore>,
    per_ip_semaphores: PerIp,
}

impl Pool {
    // The public compatibility API also identifies which gate was empty.
    #[inline(always)]
    fn acquire<E>(
        &self,
        ip: &IpAddr,
        error: impl Fn(TryAcquireError, bool) -> E,
    ) -> Result<Pair, E> {
        let global = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|e| error(e, false))?;
        let local_permit = self.per_ip_semaphores.try_acquire(ip);
        let local = local_permit.map_err(|e| error(e, true))?;
        Ok((global, local))
    }

    /// 0x47710e0 returns the 0x320-byte pool by value. Capacity is checked
    /// first, then the global Arc and registry precede the name formatting.
    #[inline(never)]
    pub(crate) fn new(global_permits: usize, per_ip_limit: usize, name: &str) -> Self {
        Self {
            global: Arc::new(Semaphore::new(global_permits)),
            per_ip_semaphores: PerIp::new(
                Registry::new(per_ip_limit),
                format!("{name}_ip_semaphore"),
            ),
        }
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

// The comparison crate supplies the 608-byte layout behind 0x1548bb0.
#[cfg(node115_observer_layout)]
use super::observer::Observer;
#[cfg(not(node115_observer_layout))]
use observer::Observer;

/// Parameters for the shared observer constructor at 0x1548bb0 (mode zero)
/// and the two fields each caller sets afterwards: the optional secondary
/// threshold at +0 and the flag at +0x25c.
#[cfg(not(node115_observer_layout))]
mod observer {
    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Observer {
        pub(crate) name: String,
        pub(crate) threshold: f64,
        pub(crate) secondary: Option<f64>,
        pub(crate) alert: bool,
    }

    impl Observer {
        pub(crate) fn create(threshold: f64, name: &str) -> Self {
            Self {
                name: name.to_owned(),
                threshold,
                secondary: None,
                alert: false,
            }
        }
    }

    impl Observer {
        pub(crate) fn with_alert(mut self, alert: f64) -> Self {
            self.secondary = Some(alert);
            self.alert = true;
            self
        }
    }
}

pub const IP_SEMAPHORE_STATS_INTERVAL_SECS: f64 = 60.0;
pub const IP_SEMAPHORE_WARN_UTILIZATION: f64 = 0.8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SemaphoreError {
    GlobalExhausted,
    IpExhausted,
    Closed,
}

/// Cloneable handle to one global pool and one registry.
#[derive(Clone, Debug)]
pub struct IpSemaphore(Arc<Pool>);

/// Both fields release on drop, in global then local order.
#[derive(Debug)]
pub struct IpSemaphorePermit {
    _global: OwnedSemaphorePermit,
    _local: OwnedSemaphorePermit,
}

impl IpSemaphore {
    pub fn new(name: &str, global_permits: usize, per_ip_limit: usize) -> Self {
        Self(Arc::new(Pool::new(global_permits, per_ip_limit, name)))
    }

    pub fn try_acquire(&self, ip: IpAddr) -> Result<IpSemaphorePermit, SemaphoreError> {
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
        self.0.try_acquire_owned(ip)
    }

    pub fn close(&self) {
        self.0.global.close();
    }

    pub fn global_available(&self) -> usize {
        self.0.global.available_permits()
    }

    pub fn ip_in_use(&self, ip: IpAddr) -> usize {
        let state = self.0.per_ip_semaphores.lock_registry();
        state
            .map
            .get(&ip)
            .map_or(0, |s| state.limit - s.available_permits())
    }
}

/// The profiled registry mutex at pool +8. Its name survives only in the
/// lock identity and the compute-observer closure; 0x47710e0 stores no copy.
#[derive(Debug)]
#[repr(C)]
pub(crate) struct PerIp {
    state: Mutex<Registry>,
    lock: LockSite,
    profile: Profile,
}

type Compute = Box<dyn Fn(String) -> Observer + Send + Sync>;
type Computes = std::collections::HashMap<
    String,
    Observer,
    std::hash::BuildHasherDefault<std::hash::DefaultHasher>,
>;

/// Pool +0x78. The timed attempt reaches `enabled` as +0x2a0 of this field.
#[repr(C)]
struct Profile {
    // Vtable 0x6496578: 24-byte capture, call_once shim 0x476fee0 and a
    // shared call/call_mut body 0x4771660.
    compute: Compute,
    acquire: Mutex<Observer>,
    // 0x64965a8 is an empty table with a zero-sized hasher; the hasher type
    // itself is not established by the constructor.
    computes: Mutex<Computes>,
    enabled: bool,
}

impl Profile {
    #[track_caller]
    fn new(acquire: Observer, compute: Compute) -> Self {
        Self {
            compute,
            acquire: Mutex::new(acquire),
            computes: Mutex::new(Computes::default()),
            enabled: true,
        }
    }
}

impl Profile {
    // The receiver is the profile block (pool +0x78, registry +0x70); the
    // registry is a separate argument (RSI/RDX at 0x4774de3 and 0x4774e29).
    // #115 records wait and hold times (0x4784a38 and 0x4784ba4..0x4784bf8:
    // checked_duration_since with backwards clock and +inf clamped to 0.0),
    // then samples after unlocking. The admission caller consumes only the result.
    #[inline(never)]
    fn timed_acquire(
        &self,
        registry: &PerIp,
        ip: &IpAddr,
        // Both paths pass this location in R8. No use survives in this body.
        _site: CodeLocation,
        _allow_sample: bool,
    ) -> (Result<OwnedSemaphorePermit, TryAcquireError>, f64, f64) {
        let start = Instant::now();
        let state = registry.lock_registry();
        let acquired = Instant::now();
        let wait = elapsed_secs(acquired, start);
        let result = Registry::acquire_locked(state, ip);
        let held = elapsed_secs(Instant::now(), acquired);
        #[cfg(feature = "tokio-permits")]
        return self.finish_sample(_allow_sample, sample_one_in, (result, wait, held));
        #[cfg(not(feature = "tokio-permits"))]
        (result, wait, held)
    }

    #[cfg(feature = "tokio-permits")]
    fn finish_sample<T>(
        &self,
        allow: bool,
        draw: impl FnOnce(std::num::NonZeroUsize) -> bool,
        timed: T,
    ) -> T {
        if allow && self.enabled {
            // At 0x4784c35 the RNG advances even though the return is ignored.
            let _ = draw(std::num::NonZeroUsize::new(50).unwrap());
        }
        timed
    }
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Profile")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// Observer threshold passed in xmm0 at 0x47712df and 0x47716af.
const PROFILE_THRESHOLD: f64 = 1.0;
const ACQUIRE_ALERT: f64 = 0.8;
const COMPUTE_ALERT: f64 = 0.5;

impl PerIp {
    #[track_caller]
    fn new(registry: Registry, name: impl Into<String>) -> Self {
        let name = name.into();
        // The acquire observer is an argument temporary held across the
        // closure allocation; its formatted name is freed after both moves.
        Self {
            state: Mutex::new(registry),
            lock: LockSite::new(name.clone()),
            profile: Profile::new(
                Observer::create(
                    PROFILE_THRESHOLD,
                    &format!("profiled_mutex/{name}/acquire_all"),
                )
                .with_secondary(ACQUIRE_ALERT).alerting_on(),
                Box::new(move |action: String| {
                    let name = format!("profiled_mutex/{name}/compute/{action}");
                    Observer::create(PROFILE_THRESHOLD, &name).with_alert(COMPUTE_ALERT)
                }),
            ),
        }
    }

    fn timed_lock(&self) -> (RegistryGuard<'_>, Instant, f64) {
        let start = Instant::now();
        let state = self.lock_registry();
        let acquired = Instant::now();
        (state, acquired, elapsed_secs(acquired, start))
    }

    #[cfg(test)]
    fn compute_observer(&self, action: &str) -> Observer {
        (self.profile.compute)(action.to_owned())
    }

    #[cfg(feature = "tokio-permits")]
    fn lock_registry(&self) -> parking_lot::MutexGuard<'_, Registry> {
        self.state.lock()
    }

    #[cfg(not(feature = "tokio-permits"))]
    fn lock_registry(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[inline]
    #[track_caller]
    fn try_acquire(&self, ip: &IpAddr) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        let location = Location::caller();
        let site = code_location(location);
        self.lock.run(
            self,
            ip,
            &site,
            false,
        )
    }
}

// In #115 the sampler 0x1562120 lives in another crate and is called
// through a GOT slot; the comparison crate supplies it from its own crate.
#[cfg(all(node115_observer_layout, feature = "tokio-permits"))]
pub(crate) use super::observer::sample_one_in;

// 0x1562120 uses the remainder of a full-width thread-local draw.
#[cfg(all(
    not(node115_observer_layout),
    any(feature = "tokio-permits", feature = "tcp-reports")
))]
#[inline(never)]
pub(crate) fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    rand::random::<usize>() % divisor.get() == 0
}

#[cfg(feature = "tokio-permits")]
type RegistryGuard<'a> = parking_lot::MutexGuard<'a, Registry>;
#[cfg(not(feature = "tokio-permits"))]
type RegistryGuard<'a> = std::sync::MutexGuard<'a, Registry>;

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

    fn acquire_locked(
        mut state: RegistryGuard<'_>,
        ip: &IpAddr,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        state.acquire(ip)
    }

    fn acquire(
        &mut self,
        ip: &IpAddr,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        if self.cadence.tick(&utc_now()) {
            prune(&mut self.map, |_, s| s.available_permits() != self.limit);
        }
        // Matches node #115 0x4784ae0 (0x476bf70) and 0x4784aee (0x476fb90)
        // out-of-line entry lookup and permit acquisition boundaries.
        let limit = &self.limit;
        slot::semaphore_slot(self.map.entry(*ip), || Arc::new(Semaphore::new(*limit)))
            .clone()
            .try_acquire_owned()
    }
}

#[inline(always)]
fn elapsed_secs(later: Instant, earlier: Instant) -> f64 {
    let secs = later
        .checked_duration_since(earlier)
        .map_or(0.0, |d| d.as_secs_f64());
    if secs.is_finite() { secs } else { 0.0 }
}

mod slot {
    use super::{Arc, Entry, IpAddr, Semaphore};

    // 0x476fb90 receives the entry and the limit capture by address.
    #[inline(never)]
    pub(super) fn semaphore_slot<'a>(
        entry: Entry<'a, IpAddr, Arc<Semaphore>>,
        make: impl FnOnce() -> Arc<Semaphore>,
    ) -> &'a mut Arc<Semaphore> {
        entry.or_insert_with(make)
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
            Some(_) => passed(now, self.interval, self.last.unwrap()),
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
#[derive(Debug)]
#[repr(transparent)]
pub(crate) struct LockSite(LockId);

pub(crate) struct Request<'a> {
    registry: &'a PerIp,
    ip: &'a IpAddr,
    site: &'a CodeLocation,
}

impl LockSite {
    #[track_caller]
    fn new(name: String) -> Self {
        Self(LockId::new(name))
    }

    #[inline]
    #[track_caller]
    pub(crate) fn run(
        &self,
        registry: &PerIp,
        ip: &IpAddr,
        site: &CodeLocation,
        skip_worker_check: bool,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        // #115 computes the lock identity (RSI, pool +0x50 at 0x4770fcb) before it
        // stores the request, and the closure reaches the request through one
        // pointer: 0x4774c50 loads registry and address, forms the profile
        // (registry +0x70) and only then loads the call site.
        let lock = &self.0;
        let request = Request { registry, ip, site };
        lock.worker_scope(
            || {
                let r = &request;
                r.registry
                    .profile
                    .timed_acquire(r.registry, r.ip, *r.site, true)
                    .0
            },
            skip_worker_check,
            on_rayon_worker,
        )
    }
}

// The packed permit model has no Rayon runtime. Only the native permit
// feature includes the worker-index branch at 0x4774cc2.
#[inline]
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

#[cfg(test)]
mod tests;

#[cfg(test)]
mod cadence_tests;

#[cfg(test)]
mod lock_tests;

// The constructor chains two by-value steps (secondary, then flag); one
// combined step leaves the two 608-byte frame slots swapped (README).
#[cfg(not(node115_observer_layout))]
impl observer::Observer {
    pub(crate) fn with_secondary(mut self, secondary: f64) -> Self {
        self.secondary = Some(secondary);
        self
    }

    pub(crate) fn alerting_on(mut self) -> Self {
        self.alert = true;
        self
    }
}
