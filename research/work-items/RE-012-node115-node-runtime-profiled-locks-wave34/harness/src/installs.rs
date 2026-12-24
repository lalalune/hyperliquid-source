//! Counted reader of the profiled lock whose operation runs on the owner's rayon pool (ThreadPool::install).
use crate::counted::CLock;
use crate::lock::{Id, Site, Tracking, overlap, scope};
use chrono::{DateTime, Utc};
use parking_lot::RwLockReadGuard;
use std::{hint::black_box, num::NonZeroUsize, time::Instant};

/// Record reached through the protected value. Only the fields the reader copies are named.
#[repr(C)]
pub struct Record {
    pub head: [u64; 2],
    pub x10: u64,
    pub x18: u64,
    pub x20: u64,
    pub x28: u64,
    pub gap: [u64; 6],
    pub x60: DateTime<Utc>,
    pub opaque: [u8; 0x10e8 - 0x6c],
    pub x10e8: (f64, f64),
}
const _: () = assert!(std::mem::offset_of!(Record, x10e8) == 0x10e8);
/// 0x470-byte protected value with the record pointer at +0x450.
#[repr(C)]
pub struct Engine {
    pub opaque: [u64; 0x8a],
    pub record: &'static Record,
    pub tail: [u64; 3],
}
/// Holder of the rayon pool (+0xb48) the operation is installed on.
#[repr(C)]
pub struct Owner {
    pub opaque: [std::sync::atomic::AtomicU64; 0x169],
    pub pool: rayon_core::ThreadPool,
}
const _: () = assert!(std::mem::offset_of!(Owner, pool) == 0xb48);

/// 0x40-byte value the reader returns.
pub struct Status {
    pub c: u64,
    pub d: u64,
    pub e: u64,
    pub ab: (f64, f64),
    pub f: DateTime<Utc>,
    pub now: DateTime<Utc>,
}

#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let seconds = end.duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}
#[inline(always)]
fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
#[inline(always)]
fn measure<S, R>(l: &CLock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (f64, f64, R) {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    (wait, held, r)
}

impl<S> CLock<S> {
    #[inline(always)]
    fn finish_read<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
    #[inline(always)]
    pub fn counted_read<T>(&self, allow: bool, site: &Site, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let (wait, held, (value, blocked)) = self.finish_read(
            allow,
            measure(self, |guard| {
                let Some(t) = tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            }),
        );
        if let Some(o) = blocked
            && let Some(t) = tracking
        {
            sampler::record(&t.samples, *site, o);
        }
        sampler::finish(&self.profile, site, self.pair, wait, held);
        value
    }
}

#[inline(always)]
fn status(r: &Record) -> Status {
    Status { c: r.x18, d: r.x10, e: r.x28, ab: r.x10e8, f: r.x60, now: Utc::now() }
}

#[inline(never)]
pub fn r_4fc4770(id: &Id, l: &CLock<Engine>, owner: &Owner, site: &Site) -> Status {
    scope(id, move || {
        let lock = l;
        let owner = owner;
        let site = *site;
        let allow = lock.enabled;
        lock.counted_read(allow, &site, move |g| owner.pool.install(move || status(g.record)))
    })
}

pub fn keep() {
    black_box(r_4fc4770 as *const ());
}
