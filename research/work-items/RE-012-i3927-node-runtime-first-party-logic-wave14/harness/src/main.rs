#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use parking_lot::{Mutex, RwLock, RwLockWriteGuard};
use std::collections::VecDeque;
use std::fmt;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use w14_dep::{
    Arg1, Arg2, ConnState, L1Map, Logger176, STATIC_CONFIG, Tag607, TrackingStub, sample_one_in,
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// =========================================================================
// 1. wrap_98 (0x15a2030, 98 B): anyhow::Error format_args wrapper
// =========================================================================
#[inline(never)]
pub fn fmt_98(args: fmt::Arguments<'_>) -> anyhow::Error {
    anyhow::Error::msg(args.to_string())
}

#[inline(never)]
pub fn wrap_98(e: anyhow::Error) -> anyhow::Error {
    fmt_98(format_args!("prefix: {e}"))
}

#[inline(never)]
pub fn wrap_98_alt(n: usize) -> anyhow::Error {
    fmt_98(format_args!("other: {n}"))
}

// =========================================================================
// 2. drop_vec_item304 (0x5a54a40, 241 B): drop_in_place::<Vec<Item304>>
// =========================================================================
#[repr(C)]
pub struct Sub240 {
    pub words: [u64; 30],
}
impl Drop for Sub240 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("sub240");
        }
        black_box(&mut self.words);
    }
}

#[repr(C)]
pub struct Sub64 {
    pub words: [u64; 8],
}
impl Drop for Sub64 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("sub64");
        }
        black_box(&mut self.words);
    }
}

#[repr(C)]
pub struct Item304 {
    pub a: Sub240,
    pub b: Sub64,
}

#[inline(never)]
pub fn drop_vec_item304_caller(v: Vec<Item304>) {
    drop(v);
}

// =========================================================================
// 3. from_iter_item48 (0x4e00a30, 438 B): Box<[Item48]>::from_iter
// =========================================================================
#[repr(C)]
pub struct Item48 {
    pub a: Option<Box<u64>>,
    pub b: Option<[u64; 2]>,
    pub c: u64,
    pub d: usize,
}

#[inline(never)]
pub fn build_box_item48(start: usize, end: usize, base: &usize) -> Box<[Item48]> {
    (start..end)
        .map(|i| Item48 {
            a: None,
            b: None,
            c: 0,
            d: i.wrapping_sub(*base),
        })
        .collect()
}

// =========================================================================
// 4. connections_new_607 (0x2ad4dc0 & 0x2ad5020, 2 x 607 B): Connections::new
// =========================================================================
#[derive(Clone, Copy)]
pub struct ConnLimits {
    pub ip_or_max: [u8; 4],
    pub flag: bool,
}

pub struct Connections607 {
    pub map: Arc<RwLock<L1Map<Ipv4Addr, ConnState>>>,
    pub logger: Arc<Mutex<Logger176>>,
    pub arg1: Arc<Arg1>,
    pub arg2: Arc<Arg2>,
    pub limits: ConnLimits,
}

#[inline(never)]
pub fn connections_new_607(
    arg1: Arc<Arg1>,
    arg2: Arc<Arg2>,
    limits: ConnLimits,
) -> Connections607 {
    let map = Arc::new(RwLock::new(L1Map::Small(VecDeque::new())));
    let name = format!("{}_connections", Tag607::A);
    let logger = Arc::new(Mutex::new(Logger176::new(&name)));
    Connections607 {
        map,
        logger,
        arg1,
        arg2,
        limits,
    }
}

#[inline(never)]
pub fn drop_logger_extra(l: Logger176) {
    drop(l);
}

// =========================================================================
// 5-10. ProfiledRwLock::compute_write (0x4fcb120, 0x4fcc3a0, 0x4fca1c0,
//       0x4fcbe60, 0x4fcc810, 0x4fca680 — 6 FDEs / 7,447 B)
// =========================================================================
pub static ARGUMENTS: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

#[inline(always)]
fn elapsed_secs(start: Instant, end: Instant) -> f64 {
    let s = end.duration_since(start).as_secs_f64();
    if s.is_finite() { s } else { 0.0 }
}

#[inline(always)]
fn nanos_u64(d: Duration) -> u64 {
    d.as_nanos().try_into().unwrap_or(u64::MAX)
}

#[inline]
fn maybe_flush(tracking: &Option<TrackingStub>) {
    if let Some(t) = tracking {
        let mut g = t.samples.lock();
        g.drain();
        drop(g);
    }
}

#[inline]
fn with_guard<T, R>(mut guard: RwLockWriteGuard<'_, T>, f: impl FnOnce(&mut T) -> R) -> R {
    let res = f(&mut *guard);
    drop(guard);
    res
}

#[repr(C)]
pub struct ProfiledRwLock<T> {
    pub head: [u8; 0x28],
    pub tracking: Option<TrackingStub>,
    pub pad1: [u8; 0x2c8],
    pub write_sample_timing: bool,
    pub pad2: [u8; 0x2af],
    pub inner: RwLock<T>,
    pub enabled: bool,
}

impl<T> ProfiledRwLock<T> {
    #[inline]
    pub fn compute_write_inline<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let (res, acquire_secs, compute_secs, allow) = {
            let f = f;
            let allow = self.enabled;
            let t0 = Instant::now();
            let guard = if let Some(t) = &self.tracking {
                let ns = nanos_u64(t.origin.elapsed()).max(1);
                t.writer.swap(ns, Ordering::SeqCst);
                let g = self.inner.write();
                t.writer.swap(0, Ordering::SeqCst);
                g
            } else {
                self.inner.write()
            };
            let t1 = Instant::now();
            let acquire_secs = elapsed_secs(t0, t1);
            let res = with_guard(guard, f);
            let compute_secs = elapsed_secs(t1, Instant::now());
            (res, acquire_secs, compute_secs, allow)
        };
        if allow && self.write_sample_timing {
            let _ = sample_one_in(NonZeroUsize::new(50).unwrap());
        }
        maybe_flush(&self.tracking);
        if acquire_secs + compute_secs > 3.0 {
            if matches!(STATIC_CONFIG.aws_name, 14 | 15 | 19 | 20 | 21 | 22 | 32) {
                let _ = &*ARGUMENTS;
            }
        }
        res
    }
}

// 5 & 6: compute_write_1124_a (0x4fcb120) & compute_write_1124_b (0x4fcc3a0)
#[inline(never)]
#[track_caller]
pub fn write_cb_1(x: &mut [u64; 13]) -> bool {
    black_box(std::panic::Location::caller());
    if black_box(false) {
        panic!("cb1");
    }
    black_box(x);
    black_box(false)
}

#[inline(never)]
#[track_caller]
pub fn write_cb_2(x: &mut [u64; 16]) -> bool {
    black_box(std::panic::Location::caller());
    if black_box(false) {
        panic!("cb2");
    }
    black_box(x);
    black_box(false)
}

#[inline(never)]
pub fn compute_write_1124_a(l: &ProfiledRwLock<[u64; 13]>) -> bool {
    l.compute_write_inline(write_cb_1)
}

#[inline(never)]
pub fn compute_write_1124_b(l: &ProfiledRwLock<[u64; 16]>) -> bool {
    l.compute_write_inline(write_cb_2)
}

#[inline(never)]
pub fn call_cbs_extra(a: &mut [u64; 13], b: &mut [u64; 16]) {
    black_box(write_cb_1(a));
    black_box(write_cb_2(b));
}

// 7: compute_write_w1201 (0x4fca1c0)
pub struct Owned1201(pub *mut u8);
impl Drop for Owned1201 {
    fn drop(&mut self) {
        let p = self.0;
        if black_box(p.is_null()) {
            black_box(self as *mut _);
            panic!("o1201_a");
        }
        for i in 0..8usize {
            black_box((p, i));
        }
    }
}

#[inline(never)]
pub fn callee_1201(x: &mut [u64; 7], a: [u8; 20], b: u32, c: Owned1201) {
    if black_box(false) {
        panic!("c1201");
    }
    black_box((x, a, b, c));
}

#[inline(never)]
pub fn invoke_w1201<F: FnOnce()>(f: F) {
    f()
}

pub fn trigger_w1201(lock: &ProfiledRwLock<[u64; 7]>, a: &[u8; 20], b: &u32, c: Owned1201) {
    let f = move |x: &mut [u64; 7]| callee_1201(x, *a, *b, c);
    invoke_w1201(move || {
        lock.compute_write_inline(f);
    });
}

// 8: compute_write_w1344a (0x4fcbe60)
#[repr(C)]
pub struct BufWithTag {
    pub buf: Vec<u8>,
    pub tag: u64,
}
pub struct Val32 {
    pub arc: Arc<Arg1>,
    pub bwt: BufWithTag,
}

#[repr(C)]
pub struct In1344a<'a> {
    pub val: Option<Val32>,
    pub lock: &'a ProfiledRwLock<Option<Val32>>,
}

#[inline(never)]
pub fn invoke_w1344a<F: FnOnce()>(f: F) {
    f()
}

pub fn trigger_w1344a(cl: In1344a<'_>) {
    invoke_w1344a(move || {
        let cl = cl;
        let In1344a { val, lock } = cl;
        lock.compute_write_inline(move |x| *x = val);
    });
}

#[inline(never)]
pub fn drop_val32_extra(v: Option<Val32>) {
    drop(v);
}

// 9: compute_write_w1344b (0x4fcc810)
pub struct BTreeWrap40(pub [u64; 3]);
impl Drop for BTreeWrap40 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("bt40");
        }
        black_box(self as *mut _);
    }
}

pub enum L1Map40 {
    Small(VecDeque<([u64; 3], [u64; 2])>),
    Large(BTreeWrap40),
}

#[repr(C)]
pub struct Val64 {
    pub head: [u64; 2],
    pub map: L1Map40,
    pub tail: [u64; 2],
}

#[repr(C)]
pub struct In1344b<'a> {
    pub val: Val64,
    pub lock: &'a ProfiledRwLock<Val64>,
}

#[inline(never)]
pub fn invoke_w1344b<F: FnOnce()>(f: F) {
    f()
}

pub fn trigger_w1344b(cl: In1344b<'_>) {
    invoke_w1344b(move || {
        let cl = cl;
        let In1344b { val, lock } = cl;
        lock.compute_write_inline(move |x| *x = val);
    });
}

#[inline(never)]
pub fn drop_val64_extra(v: Val64) {
    black_box(&v);
    drop(v);
}

// 10: compute_write_w1410 (0x4fca680)
pub struct Val104 {
    pub data: [u64; 13],
}
impl Drop for Val104 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("v104");
        }
        black_box(&mut self.data);
    }
}

#[repr(C)]
pub struct In1410<'a> {
    pub val: Val104,
    pub lock: &'a ProfiledRwLock<Val104>,
}

#[inline(never)]
pub fn invoke_w1410<F: FnOnce()>(f: F) {
    f()
}

pub fn trigger_w1410(cl: In1410<'_>) {
    invoke_w1410(move || {
        let cl = cl;
        let In1410 { val, lock } = cl;
        lock.compute_write_inline(move |x| *x = val);
    });
}

fn main() {
    black_box(wrap_98 as *const ());
    black_box(wrap_98_alt as *const ());
    black_box(drop_vec_item304_caller as *const ());
    black_box(build_box_item48 as *const ());
    black_box(connections_new_607 as *const ());
    black_box(drop_logger_extra as *const ());
    black_box(w14_dep::touch_arcs as *const ());
    black_box(w14_dep::touch_static_config as *const ());
    black_box(call_cbs_extra as *const ());
    black_box(compute_write_1124_a as *const ());
    black_box(compute_write_1124_b as *const ());
    black_box(trigger_w1201 as *const ());
    black_box(trigger_w1344a as *const ());
    black_box(drop_val32_extra as *const ());
    black_box(trigger_w1344b as *const ());
    black_box(drop_val64_extra as *const ());
    black_box(trigger_w1410 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_98_formats_error() {
        let err = wrap_98(anyhow::Error::msg("boom"));
        assert_eq!(err.to_string(), "prefix: boom");
    }

    #[test]
    fn build_box_item48_offsets_from_base() {
        let base = 10usize;
        let items = build_box_item48(10, 14, &base);
        assert_eq!(items.len(), 4);
        assert_eq!(items.iter().map(|x| x.d).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn profiled_rwlock_compute_write_updates_value() {
        let lock = ProfiledRwLock {
            head: [0u8; 0x28],
            tracking: None,
            pad1: [0u8; 0x2c8],
            write_sample_timing: false,
            pad2: [0u8; 0x2af],
            inner: RwLock::new(Val104 { data: [1u64; 13] }),
            enabled: false,
        };
        trigger_w1410(In1410 {
            val: Val104 { data: [7u64; 13] },
            lock: &lock,
        });
        assert_eq!(lock.inner.read().data, [7u64; 13]);
    }
}
