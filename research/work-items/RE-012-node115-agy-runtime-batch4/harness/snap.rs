//! Clean-room model of node #115 0x4fc3490 (2,347 B): counted profiled RwLock read installing
//! a conditional 0x80-byte snapshot query on the owner's rayon ThreadPool. MIT.
#![allow(dead_code)]
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use sampler::CodeLocation as Site;
use std::{
    alloc::{GlobalAlloc, Layout},
    hint::black_box,
    num::NonZeroUsize,
    sync::atomic::AtomicU64,
    time::Instant,
};

struct SizedAlloc;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            match align_flags(&layout) {
                0 => _rjem_malloc(layout.size()),
                flags => _rjem_mallocx(layout.size(), flags),
            }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), align_flags(&layout)) }
    }
}
#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

#[repr(C)]
pub struct Tracking {
    pub samples: Mutex<sampler::Samples>,
    pub writer: sampler::Stamp,
    pub origin: Instant,
}
#[repr(C)]
pub struct CLock<S> {
    pub head: [u64; 3],
    pub pair: (u64, u64),
    pub tracking: Option<Tracking>,
    pub middle: [u64; 89],
    pub sample_writes: bool,
    pub rest: [u64; 84],
    pub sample: bool,
    pub inner: RwLock<S>,
    pub profile: sampler::Profile,
    pub enabled: bool,
    pub pool: &'static [u64; 17],
}
#[repr(C)]
pub struct Owner {
    pub opaque: [AtomicU64; 0x169],
    pub pool: rayon_core::ThreadPool,
}

pub type Id = (u64, bool);
#[inline(never)]
pub fn scope<R>(id: &Id, run: impl FnOnce() -> R) -> R {
    if !id.1 {
        return run();
    }
    let held = black_box(id.0);
    let r = run();
    black_box(held);
    r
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
fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = sampler::writer(&t.writer);
    if writer != 0 {
        Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9)
    } else {
        None
    }
}
#[inline(always)]
fn measure_c<S, R>(l: &CLock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (f64, f64, R) {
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
            measure_c(self, |guard| {
                let Some(t) = tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            }),
        );
        if let Some(t) = tracking
            && let Some(o) = blocked
        {
            sampler::record(&t.samples, *site, o);
        }
        sampler::finish(&self.profile, site, self.pair, wait, held);
        value
    }
}

#[repr(C)]
pub struct RecSnap {
    pub head: [u64; 2],
    pub a: u64,
    pub mid: [u64; 2],
    pub b: u64,
}
#[repr(C)]
pub struct EngineSnap {
    pub opaque: [u64; 0x8a],
    pub record: &'static RecSnap,
    pub tail: [u64; 3],
}
#[repr(C)]
pub struct BigSnap {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    pub c: Vec<u8>,
    pub d: Vec<u8>,
    pub e: Vec<u8>,
    pub tail: u64,
}

#[inline(never)]
pub fn fetch_snap(rec: &&'static RecSnap) -> Option<BigSnap> {
    if black_box(rec.a) == 0 {
        None
    } else {
        Some(BigSnap {
            a: vec![1],
            b: vec![2],
            c: vec![3],
            d: vec![4],
            e: vec![5],
            tail: rec.b,
        })
    }
}

/// Model of node #115 0x4fc3490 (2,347 B).
#[inline(never)]
pub fn r_4fc3490(id: &Id, l: &CLock<EngineSnap>, owner: &Owner, site: &Site) -> Option<BigSnap> {
    scope(id, move || {
        let lock = l;
        let owner = owner;
        let site = *site;
        let allow = lock.enabled;
        lock.counted_read(allow, &site, move |g| {
            owner.pool.install(move || {
                if g.record.b == g.record.a {
                    fetch_snap(&g.record)
                } else {
                    None
                }
            })
        })
    })
}

fn main() {
    black_box(r_4fc3490 as *const ());
}
