// SPDX-License-Identifier: MIT
//! Static comparison probe. External helpers are ABI hypotheses only.
#![allow(dead_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Spot,
    Mark,
    External,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Special(bool),
    Perp(usize, Kind),
}
pub enum Map<V> {
    Small(VecDeque<(usize, V)>),
    Tree(BTreeMap<usize, V>),
}
enum Rows<V> {
    Tree(btree_map::IntoIter<usize, V>),
    Small(vec_deque::IntoIter<(usize, V)>),
}
impl<V> Iterator for Rows<V> {
    type Item = (usize, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Small(d) => d.next(),
        }
    }
}
impl<V> Map<V> {
    fn rows(self) -> Rows<V> {
        match self {
            Self::Tree(t) => Rows::Tree(t.into_iter()),
            Self::Small(d) => Rows::Small(d.into_iter()),
        }
    }
    fn search(d: &VecDeque<(usize, V)>, k: &usize) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    fn get(&self, k: usize) -> Option<&V> {
        match self {
            Self::Tree(t) => t.get(&k),
            Self::Small(d) => Self::search(d, &k)
                .ok()
                .and_then(|j| d.get(j))
                .map(|r| &r.1),
        }
    }
    fn has(&self, k: usize) -> bool {
        match self {
            Self::Tree(t) => t.contains_key(&k),
            Self::Small(d) => Self::search(d, &k).is_ok(),
        }
    }
}
type Time = [u32; 3];
#[repr(C)]
struct Price {
    px: u64,
    other: u64,
    time: Time,
    tail: u32,
}
#[repr(C)]
struct Settings([u8; 33], Option<bool>, [u8; 6]);
#[repr(C)]
struct Timer(f64, Time, Time);
#[repr(C)]
pub struct Oracle {
    rows: Vec<[Price; 3]>,
    prefix: [u64; 8],
    settings: [u64; 4],
    gap: [u8; 18],
    default: bool,
    opaque: [u8; 165],
    excluded: Map<u64>,
    caps: Map<u64>,
    timers: [u64; 4],
}
#[repr(C)]
pub struct Meta(Vec<[u8; 32]>, [u64; 7], usize);
#[cfg(not(test))]
extern "Rust" {
    fn lookup<'a>(settings: &'a [u64; 4], k: &Key) -> Option<&'a Settings>;
    fn clear(timers: &mut [u64; 4], k: &Key) -> Option<Timer>;
    fn entry(timers: &mut [u64; 4], k: Key) -> [u64; 16];
    fn ensure(e: [u64; 16]) -> *mut Timer;
    fn elapsed(now: &Time, start: &Time) -> (i64, i32);
    #[track_caller]
    fn alert(code: u8);
}
fn units(x: f64) -> u64 {
    let x = x.round().max(0.0);
    let bounded = if !x.is_finite() {
        0.0
    } else if x > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        x
    };
    bounded as u64
}
fn choose(mark: u64, external: u64, band: f64, cap: Option<u64>) -> u64 {
    if let Some(c) = cap {
        return mark.min(c);
    }
    let lo = units((1.0 - band.min(0.9)) * external as f64);
    let hi = units((1.0 + band) * external as f64);
    mark.max(lo).max(1).min(hi.max(1))
}
fn asset(k: usize) -> u32 {
    match k {
        0..=9999 => k as u32,
        10000..=99899999 => k as u32 + 100000,
        _ => u32::MAX,
    }
}
fn display(x: f64, d: &u8) -> f64 {
    let d = *d;
    const SCALE: [f64; 7] = [1., 10., 100., 1000., 10000., 100000., 1000000.];
    x / SCALE[(6 - d) as usize]
}
fn seconds((mut s, mut ns): (i64, i32)) -> f64 {
    if s < 0 && ns > 0 {
        s += 1;
        ns -= 1_000_000_000;
    }
    let result = (s as f64 + ns as f64 / 1e9).max(0.);
    if result.is_finite() {
        result
    } else {
        0.
    }
}
fn report(mode: u8, k: usize, duration: f64, threshold: f64) -> bool {
    duration > threshold && !(mode == 2 && matches!(k, 125 | 135))
}
/// # Safety
/// The opaque helpers must preserve the model layout. The entry helper
/// must return a handle for which ensure yields an exclusive live Timer.
#[no_mangle]
pub unsafe fn batch(
    o: &mut Oracle,
    mode: u8,
    now: &Time,
    meta: &Meta,
    inputs: Map<(bool, i64, f64)>,
    log: &mut Vec<String>,
) {
    let mut alarm = false;
    for (k, (flag, value, band)) in inputs.rows() {
        let key = Key::Perp(k, Kind::Mark);
        if o.excluded.has(k) {
            clear(&mut o.timers, &key);
            continue;
        }
        let i = k % 10000;
        let Some(row) = o.rows.get_mut(i) else {
            continue;
        };
        let cap = o.caps.get(k).copied();
        let mark = row[1].px;
        let external = row[2].px;
        let changed = choose(mark, external, band, cap);
        if mark == changed {
            clear(&mut o.timers, &key);
            continue;
        }
        let enabled = lookup(&o.settings, &key)
            .and_then(|s| s.1)
            .unwrap_or(o.default);
        let timer = &mut *ensure(entry(&mut o.timers, key));
        if timer.1[0] == 0 {
            timer.1 = *now;
        }
        timer.2 = *now;
        let duration = seconds(elapsed(now, &timer.1));
        if !enabled {
            continue;
        }
        if report(mode, k, duration, timer.0) {
            let id = asset(k);
            let d = &meta.0.get(i).filter(|_| k / 10000 == meta.2).unwrap()[29];
            let old = display(mark as f64, d);
            let new = display(changed as f64, d);
            let ext = display(external as f64, d);
            let max = cap.map(|x| display(x as f64, d));
            log.push(format!("Mark price clamped asset={id} mark_price={old} clamped_mark_price={new} external_perp_price={ext} max_mark_price={max:?}"));
            alarm |= !flag || value > 10_000_000_000_000;
        }
        if row[1].px != changed {
            row[1].px = changed;
            row[1].time = *now;
        }
    }
    if alarm {
        alert(8);
    }
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(test))]
fn main() {
    std::hint::black_box(batch as *const ());
}
#[cfg(test)]
use tests::{alert, clear, elapsed, ensure, entry, lookup};
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::mem::{offset_of, size_of};
    thread_local! {
        static TEST_TIMER:RefCell<Box<Timer>>=RefCell::new(Box::new(Timer(1.0,[0;3],[0;3])));
        static EVENTS:RefCell<Vec<usize>>=const{RefCell::new(Vec::new())};
    }
    pub(super) fn lookup(_: &[u64; 4], _: &Key) -> Option<&'static Settings> {
        None
    }
    pub(super) fn clear(_: &mut [u64; 4], k: &Key) -> Option<Timer> {
        let Key::Perp(k, Kind::Mark) = *k else {
            panic!()
        };
        EVENTS.with_borrow_mut(|x| x.push(k));
        None
    }
    pub(super) fn entry(_: &mut [u64; 4], _: Key) -> [u64; 16] {
        [0; 16]
    }
    pub(super) fn ensure(_: [u64; 16]) -> *mut Timer {
        TEST_TIMER.with_borrow_mut(|t| &mut **t as *mut Timer)
    }
    pub(super) fn elapsed(now: &Time, start: &Time) -> (i64, i32) {
        ((now[0] as i64) - (start[0] as i64), 0)
    }
    pub(super) fn alert(code: u8) {
        assert_eq!(code, 8);
        EVENTS.with_borrow_mut(|x| x.push(usize::MAX))
    }
    #[test]
    fn offsets() {
        assert_eq!(size_of::<Price>(), 32);
        assert_eq!(offset_of!(Price, time), 16);
        assert_eq!(offset_of!(Oracle, settings), 88);
        assert_eq!(offset_of!(Oracle, default), 138);
        assert_eq!(offset_of!(Oracle, excluded), 304);
        assert_eq!(offset_of!(Oracle, caps), 336);
        assert_eq!(offset_of!(Oracle, timers), 368);
        assert_eq!(offset_of!(Meta, 2), 80);
        assert_eq!(offset_of!(Settings, 1), 33);
        assert_eq!(offset_of!(Timer, 2), 20);
        assert_eq!(size_of::<(usize, (bool, i64, f64))>(), 32);
    }
    #[test]
    fn asymmetric_band() {
        assert_eq!(choose(1, 100, 1.5, None), 10);
        assert_eq!(choose(300, 100, 1.5, None), 250);
        assert_eq!(choose(10, 10, 0.5, None), 10);
        assert_eq!(choose(0, 0, 0., None), 1);
        assert_eq!(choose(5, 100, 0., Some(0)), 0);
        assert_eq!(choose(5, 100, 0., Some(6)), 5);
        assert_eq!(choose(5, 100, f64::NAN, None), 1);
        assert_eq!(choose(5, 100, -0.5, None), 50);
    }
    #[test]
    fn rounding() {
        for (x, n) in [
            (0.49999999999999994, 0),
            (0.5, 1),
            (1.5, 2),
            (-1.5, 0),
            (f64::NAN, 0),
            (f64::INFINITY, 0),
            (f64::MAX, u64::MAX),
            (u64::MAX as f64, u64::MAX),
            ((u64::MAX as f64).next_down(), u64::MAX - 2047),
        ] {
            assert_eq!(units(x), n)
        }
    }
    #[test]
    fn thresholds() {
        for k in [125, 135] {
            assert!(!report(2, k, 2., 1.));
            assert!(report(1, k, 2., 1.));
        }
        assert!(!report(2, 126, 1., 1.));
        assert!(report(2, 126, 1.0f64.next_up(), 1.));
        assert_eq!(seconds((-1, 900_000_000)), 0.);
        assert_eq!(seconds((0, 500_000_000)), 0.5);
        assert_eq!(asset(9999), 9999);
        assert_eq!(asset(10000), 110000);
        assert_eq!(asset(99899999), 99999999);
        assert_eq!(asset(99900000), u32::MAX);
        assert_eq!(display(20., &5), 2.);
    }
    #[test]
    #[should_panic]
    fn exponent_overflow() {
        display(2., &7);
    }
    #[test]
    fn route() {
        let price = |px| Price {
            px,
            other: 0,
            time: [0; 3],
            tail: 0,
        };
        let mut o = Oracle {
            rows: vec![[price(0), price(100), price(80)]],
            prefix: [0; 8],
            settings: [0; 4],
            gap: [0; 18],
            default: true,
            opaque: [0; 165],
            excluded: Map::Tree(BTreeMap::from([(0, 1)])),
            caps: Map::Small(VecDeque::from([(10000, 90)])),
            timers: [0; 4],
        };
        let meta = Meta(vec![[6; 32]], [0; 7], 1);
        let mut log = Vec::new();
        let inputs = |n| Map::Small(VecDeque::from([(0, (true, 0, 0.)), (10000, (true, n, 0.))]));
        // The test timer has stable storage. No mock reborrows it while the batch uses it.
        unsafe { batch(&mut o, 0, &[1, 2, 3], &meta, inputs(0), &mut log) }
        assert_eq!(o.rows[0][1].time, [1, 2, 3]);
        assert_eq!(o.rows[0][1].px, 90);
        assert!(log.is_empty());
        assert_eq!(EVENTS.take(), [0]);
        for extra in [0, 1] {
            o.rows[0][1].px = 100;
            unsafe {
                batch(
                    &mut o,
                    0,
                    &[3, 4, 5],
                    &meta,
                    inputs(10_000_000_000_000 + extra),
                    &mut log,
                )
            }
            assert_eq!(log.pop().unwrap(),"Mark price clamped asset=110000 mark_price=100 clamped_mark_price=90 external_perp_price=80 max_mark_price=Some(90.0)");
            let events = EVENTS.take();
            assert_eq!(
                events,
                if extra == 0 {
                    vec![0]
                } else {
                    vec![0, usize::MAX]
                }
            );
        }
        o.default = false;
        o.rows[0][1].px = 200;
        unsafe {
            batch(
                &mut o,
                0,
                &[4, 0, 0],
                &meta,
                Map::Tree(BTreeMap::from([(10000, (false, 1, 0.))])),
                &mut log,
            )
        }
        assert_eq!(o.rows[0][1].px, 200);
        assert!(log.is_empty() && EVENTS.take().is_empty());
        TEST_TIMER.with_borrow(|t| assert_eq!((t.1, t.2), ([1, 2, 3], [4, 0, 0])));
    }
}
