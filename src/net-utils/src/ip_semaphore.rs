//! Node #115 two-level admission at 0x4770f40 and 0x47849c0.

use node115_base::{
    l1_map::L1Map,
    lock_id::{CodeLocation, LockId},
    time::{NaiveDateTime, utc_now},
};
use std::{
    net::IpAddr,
    panic::Location,
    sync::Arc,
    time::{Duration, Instant},
};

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
    pub fn new(name: impl Into<String>, global_permits: usize, per_ip_limit: usize) -> Self {
        let name = format!("{}_ip_semaphore", name.into());
        Self(Arc::new(Pool {
            global: Arc::new(Semaphore::new(global_permits)),
            per_ip_semaphores: PerIp {
                state: Mutex::new(Registry::new(per_ip_limit)),
                lock: LockSite(LockId::new(name.clone())),
                name,
                #[cfg(feature = "tokio-permits")]
                sample_timing: true,
            },
        }))
    }

    pub fn metric_name(&self) -> &str {
        &self.0.per_ip_semaphores.name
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

#[derive(Debug)]
#[repr(C)]
struct PerIp {
    state: Mutex<Registry>,
    lock: LockSite,
    name: String,
    #[cfg(feature = "tokio-permits")]
    sample_timing: bool,
}

impl PerIp {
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
            Request {
                registry: self,
                ip,
                site: &site,
            },
            false,
        )
    }

    // #115 records wait and hold times (0x4784a38 and 0x4784ba4..0x4784bf8:
    // checked_duration_since with backwards clock and +inf clamped to 0.0),
    // then samples after unlocking. The admission caller consumes only the result.
    #[inline(never)]
    fn timed_acquire(
        &self,
        ip: &IpAddr,
        // Both paths pass this location in R8. No use survives in this body.
        _site: CodeLocation,
        _allow_sample: bool,
    ) -> (Result<OwnedSemaphorePermit, TryAcquireError>, f64, f64) {
        let start = Instant::now();
        let mut state = self.lock_registry();
        let acquired = Instant::now();
        let wait = elapsed_secs(acquired, start);
        let result = state.acquire(*ip, utc_now());
        drop(state);
        let held = elapsed_secs(Instant::now(), acquired);
        #[cfg(feature = "tokio-permits")]
        self.finish_sample(_allow_sample, sample_one_in);
        (result, wait, held)
    }

    #[cfg(feature = "tokio-permits")]
    fn finish_sample(&self, allow: bool, draw: impl FnOnce(std::num::NonZeroUsize) -> bool) {
        if allow && self.sample_timing {
            // At 0x4784c35 the RNG advances even though the return is ignored.
            let _ = draw(std::num::NonZeroUsize::new(50).unwrap());
        }
    }
}

// 0x1562120 uses the remainder of a full-width thread-local draw.
#[cfg(any(feature = "tokio-permits", feature = "tcp-reports"))]
#[inline(never)]
pub(crate) fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    rand::random::<usize>() % divisor.get() == 0
}

#[derive(Debug)]
#[repr(C)]
struct Registry {
    map: L1Map<IpAddr, Arc<Semaphore>>,
    limit: usize,
    cadence: Cadence,
}

impl Registry {
    fn new(limit: usize) -> Self {
        Self {
            map: L1Map::new(),
            limit,
            cadence: Cadence::new(IP_SEMAPHORE_STATS_INTERVAL_SECS),
        }
    }

    fn acquire(
        &mut self,
        ip: IpAddr,
        now: NaiveDateTime,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        if self.cadence.tick(&now) {
            prune(&mut self.map, |_, s| s.available_permits() != self.limit);
        }
        // Matches node #115 0x4784ae0 (0x476bf70) and 0x4784aee (0x476fb90)
        // out-of-line entry lookup and permit acquisition boundaries.
        let sem = get_or_insert_semaphore(&mut self.map, ip, self.limit);
        acquire_owned_permit(sem)
    }
}

#[inline(always)]
fn elapsed_secs(later: Instant, earlier: Instant) -> f64 {
    let secs = later
        .checked_duration_since(earlier)
        .map_or(0.0, |d| d.as_secs_f64());
    if secs == f64::INFINITY { 0.0 } else { secs }
}

#[inline(never)]
fn get_or_insert_semaphore(
    map: &mut L1Map<IpAddr, Arc<Semaphore>>,
    ip: IpAddr,
    limit: usize,
) -> Arc<Semaphore> {
    map.entry(ip)
        .or_insert_with(|| Arc::new(Semaphore::new(limit)))
        .clone()
}

#[inline(never)]
fn acquire_owned_permit(sem: Arc<Semaphore>) -> Result<OwnedSemaphorePermit, TryAcquireError> {
    sem.try_acquire_owned()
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
    last: Option<NaiveDateTime>,
}

impl Cadence {
    pub(crate) fn new(interval: f64) -> Self {
        Self {
            interval,
            last: None,
        }
    }

    #[inline(never)]
    pub(crate) fn tick(&mut self, now: &NaiveDateTime) -> bool {
        if self.last.is_some_and(|last| {
            // 0x154ce88 uses the same bounded conversion as client deadlines.
            let delay: Duration = node115_base::cadence::duration_from_seconds(self.interval);
            let nanos = delay.as_nanos().min(i64::MAX as u128) as i64;
            let deadline = last.checked_add_signed(chrono::TimeDelta::nanoseconds(nanos));
            deadline.as_ref().unwrap_or(&NaiveDateTime::MAX) >= now
        }) {
            return false;
        }
        self.last = Some(*now);
        true
    }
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
    #[inline(never)]
    #[track_caller]
    pub(crate) fn run(
        &self,
        request: Request<'_>,
        skip_worker_check: bool,
    ) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        let id = &self.0;
        // The caller site keys the worker warning independently of the lock name.
        let site = code_location(Location::caller());
        id.with_tracking(|_, _| {
            if id.deadlock_detection && !skip_worker_check && on_rayon_worker() {
                use node115_base::limited_display::LimitedDisplay;
                // The TLS snapshot at 0x4774ce1 precedes occurrence sampling.
                // The current lock is already on the stack at this point.
                let stack = LockId::held_locks();
                if let Some(n) = node115_base::occurrences::occurrence(site, Instant::now()) {
                    eprintln!(
                        "[error] {} @@ [self: {:?}] @ [stack: {:?}] n_occurrences={n}",
                        LimitedDisplay(format_args!("unexpected rayon thread index")),
                        LimitedDisplay(&id),
                        LimitedDisplay(&stack)
                    );
                }
            }
            request
                .registry
                .timed_acquire(request.ip, *request.site, true)
                .0
        })
    }
}

// The packed permit model has no Rayon runtime. Only the native permit
// feature includes the worker-index branch at 0x4774cc2.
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
