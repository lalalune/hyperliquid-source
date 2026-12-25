//! Declarations and projections for both end-root instantiations in node #115.
//! External functions are compilation boundaries. No dependency is loaded.
#![allow(dead_code)]
use std::{
    fmt,
    num::{NonZeroI32, NonZeroU64},
    sync::{Arc, LazyLock},
};
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Clock {
    pub date: NonZeroI32,
    pub seconds: u32,
    pub nanos: u32,
}
pub struct Day(pub NonZeroI32);
impl fmt::Display for Day {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe { day_fmt(self, f) }
    }
}
// The caller only shares the handle. These owned fields stand in for opaque drop work.
pub struct Db {
    root: String,
    db: Vec<u64>,
}
#[repr(C)]
pub struct Config {
    prefix: [u8; 24],
    pub cham_dir: String,
    rest: [u8; 32],
}

unsafe extern "Rust" {
    pub fn day_fmt(a: &Day, f: &mut fmt::Formatter<'_>) -> fmt::Result;
    pub static STATIC_CONFIG: LazyLock<Config>;
    pub fn now() -> Clock;
    pub fn hour(c: &Clock) -> u8;
    pub fn local(c: &Clock, off: i32) -> Option<Clock>;
    pub fn plus_days(day: NonZeroI32, diff: i32) -> Option<NonZeroI32>;
    pub fn cleanup(chain: u8, dir: String);
    pub fn maintain(a: Arc<Db>, b: bool);
}

// Instantiate the shared Arc<Db> and thread-packet drops in this crate.
pub fn use_db(db: Arc<Db>) {
    drop(db);
}
pub fn use_spawn() {
    std::thread::spawn(|| unsafe {
        hour(&now());
    });
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Freeze {
    // The selector tests the low 32 bits and copies the entire two-word slot.
    pub tag: u64,
    pub height: u64,
}
#[repr(C)]
pub struct Context {
    pub skip0: [u8; 0x10],
    pub initial_height: u64,
    pub version: u64,
    pub skip1: [u8; 8],
    pub height: u64,
}
impl Context {
    pub fn height(&self) -> u64 {
        self.height
    }
}
#[repr(C)]
pub struct Locus {
    pub context: Context,
}
#[repr(C)] // N is 0 or 0xb70. Only accessed fields are projected.
pub struct State<const N: usize> {
    pub locus: Locus,
    pub skip2: [u8; 0x60 - 0x30],
    pub clock: Clock,
    pub skip3: [u8; 0xb9a - 0x6c],
    pub inserted: [u8; N],
    pub chain: u8,
    pub skip4: [u8; 0x10e8 - 0xb9b],
    pub freeze: Freeze,
    pub skip5: [u8; 0x2c20 - 0x10f8],
    pub db: Arc<Db>,
    pub skip6: [u8; 0x39c8 - 0x2c28],
    // No zero guard precedes the native unsigned division.
    pub cadence: NonZeroU64,
    pub tail: [u8; 0x42c8 - 0x39d0],
}
pub struct Snapshot {
    pub hardfork_version: u64,
    pub initial_height: u64,
    pub height: u64,
    pub scheduled_freeze: Freeze,
    pub consensus_time: Clock,
    pub wall_clock_time: Clock,
}
// Both specializations cross this crate boundary and inline under ThinLTO.
fn summary<const N: usize>(s: &State<N>) -> Snapshot {
    Snapshot {
        hardfork_version: s.locus.context.version,
        initial_height: s.locus.context.initial_height,
        height: s.locus.context.height(),
        scheduled_freeze: s.freeze,
        consensus_time: s.clock,
        wall_clock_time: unsafe { now() },
    }
}

pub fn compact_summary(s: &State<0>) -> Snapshot {
    summary(s)
}
pub fn expanded_summary(s: &State<0xb70>) -> Snapshot {
    summary(s)
}
impl<const N: usize> State<N> {
    #[inline(always)]
    pub fn frozen(&self) -> bool {
        if self.freeze.tag as u32 == 1 {
            let freeze_height = self.freeze.height;
            assert!(freeze_height >= self.locus.context.height());
            freeze_height == self.locus.context.height()
        } else {
            false
        }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Clock>() == 12);
    assert!(size_of::<State<0>>() == 0x42c8);
    assert!(size_of::<State<0xb70>>() == 0x4e38);
    assert!(offset_of!(State<0>, chain) == 0xb9a);
    assert!(offset_of!(State<0>, freeze) == 0x10e8);
    assert!(offset_of!(State<0>, db) == 0x2c20);
    assert!(offset_of!(State<0>, cadence) == 0x39c8);
    assert!(offset_of!(State<0xb70>, cadence) == 0x4538);
    assert!(size_of::<Snapshot>() == 64);
    assert!(offset_of!(Snapshot, scheduled_freeze) == 0);
    assert!(offset_of!(Snapshot, hardfork_version) == 0x10);
    assert!(offset_of!(Snapshot, consensus_time) == 0x28);
    assert!(offset_of!(Snapshot, wall_clock_time) == 0x34);
};
