//! Independent Rust 1.95.0 reconstruction of two uncovered profiled-RwLock FDEs
//! in Linux x86-64 node #115 (`node-runtime`, `#3927`):
//! - `0x4fbcb40..0x4fbd40a` (`2,250 B`, `53` relocs): profiled read cloning 64-byte `L1Map`-bearing state
//! - `0x4fbe360..0x4fbebda` (`2,170 B`, `51` relocs): profiled read projecting `L1Map<[u8; 20], Val20>` to `L1Map<[u8; 20], u32>`
#![forbid(unsafe_code)]

mod l1map;

use l1map::L1Map;
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use sampler::CodeLocation as Site;
use std::collections::VecDeque;
use std::hint::black_box;
use std::num::NonZeroUsize;
use std::sync::LazyLock;
use std::time::Instant;

static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([0; 3]));

#[repr(C)]
pub struct Tracking {
    pub samples: Mutex<sampler::Samples>,
    pub writer: sampler::Stamp,
    pub origin: Instant,
}

#[repr(C)]
pub struct Lock<S> {
    pub prefix: [u64; 5],
    pub tracking: Option<Tracking>,
    pub middle: [u64; 89],
    pub sample_writes: bool,
    pub rest: [u64; 84],
    pub sample: bool,
    pub inner: RwLock<S>,
    pub enabled: bool,
}

pub type Id = (u64, bool);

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
fn measure_whr<S, R>(l: &Lock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (f64, f64, R) {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    (wait, held, r)
}

#[inline(always)]
fn measure_rwh<S, R>(l: &Lock<S>, f: impl FnOnce(RwLockReadGuard<'_, S>) -> R) -> (R, f64, f64) {
    let start = Instant::now();
    let guard = l.inner.read();
    let acquired = Instant::now();
    let wait = elapsed(start, acquired);
    let r = f(guard);
    let held = elapsed(acquired, Instant::now());
    (r, wait, held)
}

#[inline(always)]
fn report_slow(seconds: f64) {
    if seconds > 3.0 && sampler::enabled() {
        LazyLock::force(&REPORT);
    }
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
    fn timed_whr<T>(&self, allow: bool, site: &Site, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let (wait, held, (value, blocked)) = self.finish_sample(
            allow,
            measure_whr(self, |guard| {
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
        report_slow(wait + held);
        value
    }

    #[inline(always)]
    fn timed_rwh<T>(&self, allow: bool, site: &Site, read: impl FnOnce(&S) -> T) -> T {
        let tracking = &self.tracking;
        let ((value, blocked), wait, held) = self.finish_sample(
            allow,
            measure_rwh(self, |guard| {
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
        report_slow(wait + held);
        value
    }
}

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

// === Target 1: 0x4fbcb40..0x4fbd40a (2,250 B, 53 relocs) ===
#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct State64 {
    pub a: u64,
    pub b: f64,
    pub map: L1Map<u64, u64>,
    pub c: f64,
    pub d: u64,
}
const _: () = assert!(std::mem::size_of::<State64>() == 0x40);
const _: () = assert!(std::mem::offset_of!(Lock<State64>, inner) == 0x6a8);
const _: () = assert!(std::mem::offset_of!(Lock<State64>, enabled) == 0x6f0);

impl Clone for State64 {
    #[inline]
    fn clone(&self) -> Self {
        let d = self.d;
        let map = self.map.clone();
        let c = self.c;
        Self { a: self.a, b: self.b, map, c, d }
    }
}

#[inline(never)]
pub fn target_4fbcb40(id: &Id, l: &Lock<State64>, site: &Site) -> State64 {
    scope(id, move || {
        let lock = l;
        let allow = lock.enabled;
        lock.timed_rwh(allow, site, |g| g.clone())
    })
}

// === Target 2: 0x4fbe360..0x4fbebda (2,170 B, 51 relocs) ===
#[repr(C)]
pub struct Val20 {
    pub a: [u32; 2],
    pub field: u32,
    pub b: [u32; 2],
}
const _: () = assert!(std::mem::size_of::<([u8; 20], Val20)>() == 0x28);

#[repr(C)]
pub struct MapState56 {
    pub map: L1Map<[u8; 20], Val20>,
    pub tail: [u64; 3],
}
const _: () = assert!(std::mem::size_of::<MapState56>() == 0x38);
const _: () = assert!(std::mem::offset_of!(Lock<MapState56>, inner) == 0x6a8);
const _: () = assert!(std::mem::offset_of!(Lock<MapState56>, enabled) == 0x6e8);

#[inline(never)]
pub fn gather_entries<I: Iterator<Item = ([u8; 20], u32)>>(it: I) -> Vec<([u8; 20], u32)> {
    it.collect()
}

#[inline(never)]
pub fn build_map(v: Vec<([u8; 20], u32)>) -> L1Map<[u8; 20], u32> {
    let mut dq = VecDeque::new();
    for x in v {
        dq.push_back(x);
    }
    L1Map::Small(dq)
}

#[inline(never)]
pub fn target_4fbe360(id: &Id, l: &Lock<MapState56>, site: &Site) -> L1Map<[u8; 20], u32> {
    scope(id, move || {
        l.timed_whr(l.enabled, site, |g| {
            build_map(gather_entries(g.map.iter().map(|(k, v)| (*k, v.field))))
        })
    })
}

fn main() {
    black_box((
        target_4fbcb40 as *const (),
        target_4fbe360 as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_lock<S>(value: S) -> Lock<S> {
        Lock {
            prefix: [0; 5],
            tracking: None,
            middle: [0; 89],
            sample_writes: false,
            rest: [0; 84],
            sample: false,
            inner: RwLock::new(value),
            enabled: false,
        }
    }

    #[test]
    fn target_4fbcb40_clones_small_and_large_state64() {
        let mut dq = VecDeque::new();
        dq.push_back((10, 20));
        dq.push_back((30, 40));
        let lock_small = make_lock(State64 {
            a: 1,
            b: 2.5,
            map: L1Map::Small(dq.clone()),
            c: 3.25,
            d: 99,
        });
        let site = Site { fln: "test.rs", line: 1 };
        let got_small = target_4fbcb40(&(0, false), &lock_small, &site);
        assert_eq!(got_small.a, 1);
        assert_eq!(got_small.b, 2.5);
        assert_eq!(got_small.c, 3.25);
        assert_eq!(got_small.d, 99);
        assert_eq!(got_small.map, L1Map::Small(dq));

        let mut bt = BTreeMap::new();
        bt.insert(7, 77);
        let lock_large = make_lock(State64 {
            a: 2,
            b: -1.5,
            map: L1Map::Large(bt.clone()),
            c: 4.5,
            d: 100,
        });
        let got_large = target_4fbcb40(&(42, true), &lock_large, &site);
        assert_eq!(got_large.map, L1Map::Large(bt));
    }

    #[test]
    fn target_4fbe360_projects_val20_field_into_small_map() {
        let k1 = [0x11u8; 20];
        let k2 = [0x22u8; 20];
        let mut dq = VecDeque::new();
        dq.push_back((k1, Val20 { a: [1, 2], field: 101, b: [3, 4] }));
        dq.push_back((k2, Val20 { a: [5, 6], field: 202, b: [7, 8] }));
        let lock = make_lock(MapState56 {
            map: L1Map::Small(dq),
            tail: [0; 3],
        });
        let site = Site { fln: "test.rs", line: 2 };
        let projected = target_4fbe360(&(1, true), &lock, &site);
        let expected = L1Map::Small(VecDeque::from([(k1, 101), (k2, 202)]));
        assert_eq!(projected, expected);
    }

    #[test]
    fn target_4fbe360_projects_large_btree_map() {
        let k = [0x33u8; 20];
        let mut bt = BTreeMap::new();
        bt.insert(k, Val20 { a: [0, 0], field: 777, b: [0, 0] });
        let lock = make_lock(MapState56 {
            map: L1Map::Large(bt),
            tail: [0; 3],
        });
        let site = Site { fln: "test.rs", line: 3 };
        let projected = target_4fbe360(&(0, false), &lock, &site);
        assert_eq!(projected, L1Map::Small(VecDeque::from([(k, 777)])));
    }
}
