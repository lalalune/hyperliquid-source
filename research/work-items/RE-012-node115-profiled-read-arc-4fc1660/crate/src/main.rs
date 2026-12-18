use node_calls::{sample_one_in, Limiters, Permits, ReadSite, Tracking, STATIC_CONFIG};
use parking_lot::{Mutex, MutexGuard, RwLock, RwLockReadGuard};
use std::{hint::black_box, num::NonZeroUsize, sync::{atomic::{AtomicU64, Ordering}, Arc, LazyLock}, time::{Duration, Instant}};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub static ARGUMENTS: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

#[inline(always)]
fn elapsed_secs(start: Instant, end: Instant) -> f64 {
    let s = end.duration_since(start).as_secs_f64();
    if s.is_finite() { s } else { 0.0 }
}
#[repr(C)]
pub struct Profile<const N: usize> {
    pub opaque: [u64; N],
    pub sample_timing: bool,
}

#[repr(C)]
pub struct MutexFirst<T, const N: usize> { pub inner: Mutex<T>, pub profile: Profile<N> }
#[repr(C)]
pub struct ProfileFirst<T, const N: usize> { pub profile: Profile<N>, pub inner: Mutex<T> }


impl<const N: usize> Profile<N> {
    #[inline(always)]
    pub fn finish_sample<X>(&self, allow: bool, draw: impl FnOnce(NonZeroUsize) -> bool, timed: X) -> X {
        if allow && self.sample_timing {
            let _ = draw(NonZeroUsize::new(50).unwrap());
        }
        timed
    }
}

pub trait Guarded {
    type T;
    type P;
    fn mutex(&self) -> &Mutex<Self::T>;
    fn profile(&self) -> &Self::P;
}
macro_rules! guarded { ($ty:ident) => {
impl<T, const N: usize> Guarded for $ty<T, N> {
    type T = T;
    type P = Profile<N>;
    #[inline(always)] fn mutex(&self) -> &Mutex<T> { &self.inner }
    #[inline(always)] fn profile(&self) -> &Profile<N> { &self.profile }
}
} }
guarded!(MutexFirst);
guarded!(ProfileFirst);

#[inline(always)]
fn measure<L: Guarded, R>(l: &L, f: impl FnOnce(MutexGuard<'_, L::T>) -> R) -> (R, f64, f64) {
    let start = Instant::now();
    let guard = l.mutex().lock();
    let acquired = Instant::now();
    let wait = elapsed_secs(start, acquired);
    let result = f(guard);
    let held = elapsed_secs(acquired, Instant::now());
    (result, wait, held)
}

#[inline(always)]
pub fn compute<const N: usize, L: Guarded<P = Profile<N>>, R>(l: &L, f: impl FnOnce(&mut L::T) -> R) -> R {
    let measured = measure(l, |mut guard| f(&mut guard));
    let (result, _wait, _held) = l.profile().finish_sample(true, sample_one_in, measured);
    result
}

#[inline(always)]
fn compute_flagged<L: Guarded, R>(l: &L, sample_timing: &bool, f: impl FnOnce(&mut L::T) -> R) -> R {
    let (result, _wait, _held) = {
        let start = Instant::now();
        let mut guard = l.mutex().lock();
        let acquired = Instant::now();
        let wait = elapsed_secs(start, acquired);
        let result = f(&mut *guard);
        let held = elapsed_secs(acquired, Instant::now());
        (result, wait, held)
    };
    if *sample_timing {
        let _ = sample_one_in(NonZeroUsize::new(50).unwrap());
    }
    result
}

#[inline(never)]
pub fn lock_touch(l: &ProfileFirst<u64, 89>) { compute_flagged(l, &l.profile.sample_timing, |_| ()) }
#[inline(never)]
pub fn lock_select(l: &MutexFirst<Limiters, 0>, kind: &bool) -> (Arc<Permits>, f64) {
    let kind = *kind;
    compute(l, move |x| x.select(kind))
}
#[inline(always)]
fn nanos(d: Duration) -> u64 { d.as_nanos().try_into().unwrap_or(u64::MAX) }
#[inline(always)]
fn overlap(reader: u64, writer: u64, end: u64) -> f64 { end.saturating_sub(reader.max(writer)) as f64 / 1e9 }
#[inline(always)]
fn now(t: &Tracking) -> u64 { nanos(t.origin.elapsed()) }

#[inline(always)]
fn tracked<T, R>(t: &Tracking, guard: RwLockReadGuard<'_, T>, f: impl FnOnce(&T) -> R) -> (R, Option<f64>) {
    let start = now(t);
    let r = f(&guard);
    let writer = t.writer.load(Ordering::SeqCst);
    let d = (writer != 0).then(|| overlap(start, writer, now(t)));
    drop(guard);
    (r, d)
}

#[repr(C)]
pub struct ProfiledRwLock<T> {
    pub head: [u64; 5],
    pub tracking: Option<Tracking>,
    pub stats: [u8; 0x570],
    pub read_profile: Profile<0>,
    pub inner: RwLock<T>,
    pub enabled: bool,
}

impl<T> ProfiledRwLock<T> {
    #[inline(always)]
    pub fn compute_read<R>(&self, site: &ReadSite, f: impl FnOnce(&T) -> R) -> R {
        let allow = self.enabled;
        let t0 = Instant::now();
        let guard = self.inner.read();
        let t1 = Instant::now();
        let wait = elapsed_secs(t0, t1);
        let (result, delay) = match &self.tracking {
            None => {
                let r = f(&guard);
                drop(guard);
                (r, None)
            }
            Some(t) => tracked(t, guard, f),
        };
        let held = elapsed_secs(t1, Instant::now());
        let (result, delay, wait, held) = self.read_profile.finish_sample(
            allow, sample_one_in, (result, delay, wait, held),
        );
        if let Some(t) = &self.tracking {
            if let Some(d) = delay {
                t.record(*site, d);
            }
        }
        if wait + held > 3.0 {
            if matches!(STATIC_CONFIG.aws_name, 14 | 15 | 19 | 20 | 21 | 22 | 32) {
                let _ = &*ARGUMENTS;
            }
        }
        result
    }
}

#[repr(C)]
pub struct Big { pub a: [u64; 0x2b4], pub x15a0: u64, pub b: [u64; 0x486], pub x39d8: u64 }
#[repr(C)]
pub struct State { pub pad: [u64; 0x8a], pub big: &'static Big, pub rest: [u64; 3] }

pub type Shared = AtomicU64;

#[repr(C)]
pub struct ArcState { pub pad: [u64; 0x8b], pub shared: Arc<Shared>, pub rest: [u64; 2] }

#[inline(never)]
pub fn read_arc(l: &ProfiledRwLock<ArcState>, site: &ReadSite) -> Arc<Shared> { l.compute_read(site, |s| s.shared.clone()) }

#[inline(never)]
pub fn read_15a0(l: &ProfiledRwLock<State>, site: &ReadSite) -> u64 { l.compute_read(site, |s| s.big.x15a0) }
#[inline(never)]
pub fn read_39d8(l: &ProfiledRwLock<State>, site: &ReadSite) -> u64 { l.compute_read(site, |s| s.big.x39d8) }

fn main() {
    black_box(read_arc as *const ());
}
