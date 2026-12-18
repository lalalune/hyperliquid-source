use calls::{Label, Tracking};
use std::{hint::black_box, num::NonZeroUsize, time::Instant};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Runner {
    head: [u64; 3],
    pair: (u64, u64),
    tracking: Option<Tracking>,
    stats: [u8; 0x570],
    sample: bool,
    lock: parking_lot::RwLock<Engine>,
    profile: [u64; 4],
    enabled: bool,
    #[cfg(not(snapshot_probe))]
    pool: rayon_core::ThreadPool,
    #[cfg(snapshot_probe)]
    pool: &'static [u64; 17],
}
#[repr(C)]
struct Engine {
    opaque: [u64; 138],
    record: &'static [u64; 5],
    rest: [u64; 3],
}
const _: () = assert!(std::mem::offset_of!(Runner, pool) == 0xb48);
type Capture<'a> = (&'a Runner, &'a Runner, &'a Label);
#[inline(always)]
fn elapsed(start: Instant, end: Instant) -> f64 {
    let s = end.duration_since(start).as_secs_f64();
    if s.is_finite() { s } else { 0. }
}
#[inline(always)]
fn delay(t: &Tracking, start: u64) -> Option<f64> {
    let writer = calls::writer(t);
    (writer != 0).then(|| now(t).saturating_sub(start.max(writer)) as f64 / 1e9)
}
#[inline(always)]
fn now(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
#[inline(always)]
fn measure<R>(l: &Runner, f: impl FnOnce(&Engine) -> R) -> (f64, f64, (R, Option<f64>)) {
    let t0 = Instant::now();
    let guard = l.lock.read();
    let t1 = Instant::now();
    let wait = elapsed(t0, t1);
    let out = (move |guard: parking_lot::RwLockReadGuard<Engine>| match &l.tracking {
        #[cfg(no_return)]
        None => (f(&guard), None),
        #[cfg(not(no_return))]
        None => return (f(&guard), None),
        Some(t) => {
            let start = now(t);
            let result = f(&guard);

            (result, delay(t, start))
        }
    })(guard);
    let held = elapsed(t1, Instant::now());
    (wait, held, out)
}
#[inline(always)]
fn sample<X>(l: &Runner, allow: bool, timed: X) -> X {
    if allow && l.sample {
        let _ = calls::draw(NonZeroUsize::new(50).unwrap());
    }
    timed
}
#[inline(always)]
fn read<R>((l, owner, label): Capture<'_>, f: impl FnOnce(&Runner, &Engine) -> R) -> R {
    let name = *label;
    let tracking = &l.tracking;
    let (wait, held, (result, delay)) = sample(l, l.enabled, measure(l, |s| f(owner, s)));
    if let (Some(t), Some(d)) = (tracking, delay) {
        calls::record(t, name, d);
    }
    calls::finish(&l.profile, &name, l.pair, wait, held);
    result
}
#[cfg(snapshot_probe)]
#[inline(never)]
fn dispatch(pool: &u64, e: &Engine) -> Snapshot {
    assert!(black_box((pool, e)).0 != &0);
    black_box(Snapshot(std::sync::Arc::new(Live::Other), None, 0))
}
#[cfg(not(snapshot_probe))]
#[inline(never)]
fn dispatch(pool: &rayon_core::ThreadPool, e: &Engine) -> Snapshot {
    black_box((pool, e));
    assert!(black_box(true));
    black_box(Snapshot(std::sync::Arc::new(Live::Other), None, 0))
}
#[inline(never)]
fn snapshot(input: Capture<'_>) -> Snapshot {
    #[cfg(snapshot_probe)]
    return read(input, |owner, s| dispatch(&owner.pool[16], s));
    #[cfg(not(snapshot_probe))]
    return read(input, |owner, s| dispatch(&owner.pool, s));
}
#[inline(never)]
pub fn wrapper(x: Capture) -> Snapshot {
    snapshot(x)
}
pub fn retain() {
    #[cfg(not(snapshot_probe))]
    black_box(live_wrapper as *const ());
    black_box(wrapper as *const ());
    black_box(dispatch as *const ());
}
#[cfg(not(snapshot_probe))]
#[inline(never)]
fn live(input: Capture<'_>) -> Live {
    read(input, |owner, s| owner.pool.install(move || encode(s)))
}
#[cfg(not(snapshot_probe))]
#[inline(always)]
fn encode(s: &Engine) -> Live {
    let [_, _, a, b, c] = *s.record;
    Live::Empty(a, [b, c])
}
#[cfg(not(snapshot_probe))]
#[inline(never)]
pub fn live_wrapper(x: Capture) -> Live {
    live(x)
}
