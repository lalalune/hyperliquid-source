//! Clean-room model of node #115 node-runtime profiled read closure 0x2a50930 (2,855 B). MIT.
#![allow(dead_code)]
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use sampler::{ActionError, CodeLocation as Site};
use std::{
    alloc::{GlobalAlloc, Layout},
    hint::black_box,
    num::NonZeroUsize,
    sync::LazyLock,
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

static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct Tracking {
    samples: Mutex<sampler::Samples>,
    writer: sampler::Stamp,
    origin: Instant,
}

#[repr(C)]
pub struct Lock<S> {
    prefix: [u64; 5],
    tracking: Option<Tracking>,
    rest: [u64; 174],
    sample: bool,
    inner: RwLock<S>,
    enabled: bool,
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
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

struct Timed<R> {
    wait: f64,
    held: f64,
    value: R,
}

#[inline(always)]
fn measure<G, R>(acquire: impl FnOnce() -> G, work: impl FnOnce(G) -> R) -> Timed<R> {
    let start = Instant::now();
    let guard = acquire();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let value = work(guard);
    let held = elapsed(acquired, Instant::now());
    Timed { wait, held, value }
}

#[inline(always)]
fn report_slow(seconds: f64) {
    if seconds > 3.0 && sampler::enabled() {
        LazyLock::force(&REPORT);
    }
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

#[inline(never)]
pub fn hold<T>(value: T) {
    drop(black_box(value));
}

impl<S> Lock<S> {
    #[inline(always)]
    fn finish_sample<X>(&self, allow: bool, timed: X) -> X {
        if allow && self.sample {
            let _ = sampler::sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        timed
    }

    #[inline(always)]
    fn timed_10<'g, T>(
        &'g self,
        tracking: &Option<Tracking>,
        read: impl FnOnce(RwLockReadGuard<'g, S>) -> (T, Option<f64>),
        site: &Site,
    ) -> T {
        let allow = self.enabled;
        let Timed { wait, held, value: (value, blocked) } =
            self.finish_sample(allow, measure(|| self.inner.read(), read));
        if let Some(t) = tracking
            && let Some(o) = blocked
        {
            sampler::record(&t.samples, *site, o);
        }
        report_slow(wait + held);
        value
    }

    #[inline(always)]
    pub fn compute_read_10<T>(&self, id: &Id, read: impl FnOnce(&S) -> T, site: &Site) -> T {
        scope(id, move || {
            let place;
            let tracked = move |guard: RwLockReadGuard<'_, S>| {
                let Some(t) = &self.tracking else {
                    return (read(&guard), None);
                };
                let enter = nanos(t);
                let value = read(&guard);
                (value, overlap(t, enter))
            };
            place = *site;
            self.timed_10(&self.tracking, tracked, &place)
        })
    }
}

#[repr(C)]
pub struct Record2a5 {
    pub pad: [u8; 0x1330],
    pub ch: sampler::Clearinghouse,
}

#[repr(C)]
pub struct Engine2a5 {
    pub opaque: [u64; 0x8a],
    pub record: &'static Record2a5,
    pub tail: [u64; 3],
}

/// Model of node #115 0x2a50930 (2,855 B): scope closure inside compute_read_10.
#[inline(never)]
pub fn r_2a50930(id: &Id, l: &Lock<Engine2a5>, key: String, site: &Site) -> Result<f64, ActionError> {
    l.compute_read_10(
        id,
        move |g| sampler::lookup_account(&g.record.ch, &key).map(|a| a.raw as f64 / 1_000_000.0),
        site,
    )
}

fn main() {
    black_box((
        r_2a50930 as *const (),
        hold::<ActionError> as *const (),
        hold::<Result<f64, ActionError>> as *const (),
    ));
}
