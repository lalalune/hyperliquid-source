//! Profiled read/write lock, as far as its constructor needs it.
use base::*;
use std::cell::UnsafeCell;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

/// Stand-in for the layout of an unlocked parking_lot lock (the value stays last).
pub struct RwLock<T: ?Sized> {
    state: AtomicUsize,
    value: UnsafeCell<T>,
}
impl<T> RwLock<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicUsize::new(0),
            value: UnsafeCell::new(value),
        }
    }
}
#[derive(Clone, Copy)]
pub struct Warn(pub f64);
#[derive(Clone, Copy)]
pub struct Sample(pub f64);
pub type Primary = L1Map<&'static str, Warn>;
pub type Secondary = L1Map<&'static str, Sample>;
pub static SAMPLE: AtomicBool = AtomicBool::new(true);
pub struct Profile {
    parts: [Part; 1],
    a: Part,
    b: Part,
    c: Part,
    on: bool,
    r: [u64; 0x50],
}
impl Profile {
    #[inline(never)]
    pub fn new(name: &str, write: bool, p: Option<Primary>, s: Option<Secondary>) -> Self {
        black_box((name, write, &p, &s));
        Self {
            parts: [Part::new(0)],
            a: Part::new(1),
            b: Part::new(2),
            c: Part::new(3),
            on: write,
            r: black_box([0; 0x50]),
        }
    }
}
const _: () = assert!(size_of::<Profile>() == 0x2a8);
pub struct Tracking {
    x: [u64; 31],
    at: Instant,
}
pub struct Minutes {
    last: u64,
    unit: u64,
    cap: u64,
    n: u64,
}
impl Minutes {
    pub fn new() -> Self {
        Self {
            last: 0,
            unit: 60_000,
            cap: 525_600,
            n: 0,
        }
    }
}
pub struct ProfiledRwLock<T> {
    inner: RwLock<T>,
    id: LockId,
    write: Profile,
    read: Profile,
    last: Option<u64>,
    name: String,
    tracking: Option<Tracking>,
    minutes: Minutes,
    sample: bool,
}
impl<T> ProfiledRwLock<T> {
    #[inline]
    pub fn profiled(
        value: T,
        name: &str,
        primary: impl Into<Option<Primary>>,
        secondary: impl Into<Option<Secondary>>,
    ) -> Self {
        Self::new(value, name, primary.into(), secondary.into())
    }
    #[inline]
    pub fn new(value: T, name: &str, primary: Option<Primary>, secondary: Option<Secondary>) -> Self {
        let inner = RwLock::new(value);
        let label = name.to_owned();
        // An ordered load. Relaxed gives another body; Acquire and SeqCst give the same one.
        let sample = SAMPLE.load(Ordering::Acquire);
        let id = LockId::new(name.to_owned());
        let write = Profile::new(name, true, primary.clone(), secondary.clone());
        let read = Profile::new(name, false, primary, secondary);
        Self {
            inner,
            id,
            write,
            read,
            last: None,
            name: label,
            tracking: None,
            minutes: Minutes::new(),
            sample,
        }
    }
}
