//! net_utils/src/rw_lock.rs writer-overlap tracking constructor (0x4771dc0).
//!
//! Layout read from 0x4771dc0 and its drain 0x47718a0: Tracking is 0x108 bytes,
//! a parking_lot mutex at +0 around {DailyLiner +0x8, delay map +0xb8, flush gate
//! +0xd8}, the writer word at +0xf0 and the time origin at +0xf8. Declaration
//! order (not memory order) fixes the store order of the literal.
use boundary::{Liner, Stamp, start, utc_now};
use hashbrown::HashMap;
use parking_lot::Mutex;
use std::{
    hash::{BuildHasherDefault, DefaultHasher},
    sync::atomic::AtomicU64,
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadSite {
    Caller(CodeLocation),
    Named(&'static str),
}

#[derive(Clone, Copy, Default)]
pub struct WriterDelay {
    pub count: u64,
    pub total_seconds: f64,
    pub max_seconds: f64,
}

pub type Delays = HashMap<ReadSite, WriterDelay, BuildHasherDefault<DefaultHasher>>;

/// Same fields as node115-base cadence::FlushGate (tick at 0x154ce40).
pub struct FlushGate {
    interval: f64,
    last: Option<Stamp>,
}

impl FlushGate {
    /// A fresh gate takes its first tick at construction: with no previous
    /// sample the inlined tick only stores the current time.
    #[inline]
    pub fn started(interval: f64) -> Self {
        let mut gate = Self {
            interval,
            last: None,
        };
        gate.tick(&utc_now());
        gate
    }

    #[inline]
    pub fn tick(&mut self, now: &Stamp) -> bool {
        if let Some(previous) = self.last {
            if boundary::due(previous, self.interval, now) {
                return false;
            }
        }
        self.last = Some(*now);
        true
    }
}

pub struct Report {
    by_reader: Delays,
    stream: Liner,
}

pub struct Samples {
    report: Report,
    gate: FlushGate,
}

pub struct Tracking {
    origin: Instant,
    writer: AtomicU64,
    samples: Mutex<Samples>,
}

impl Tracking {
    /// The delay map is an operand temporary and the formatted path a
    /// statement temporary: unwinding from 0x1546700 frees the map first.
    pub fn new(name: &str) -> Self {
        let gate = FlushGate::started(30.0);
        let origin = Instant::now();
        Self {
            samples: Mutex::new(Samples {
                report: Report {
                    by_reader: Delays::default(),
                    stream: start(&format!("blocked_writer/profiled_rw_lock/{name}")),
                },
                gate,
            }),
            writer: AtomicU64::new(0),
            origin,
        }
    }
}

/// Layout stand-in for the 0xb28-byte ProfiledRwLock<T> seen at 0x567bc40: the
/// name String at +0x10 and the optional tracking at +0x28 (None: Instant
/// nanos 1e9 at +0x128). The other fields are only carried and dropped.
#[repr(C)]
pub struct ProfiledRwLock<T> {
    pub reads: AtomicU64,
    pub writes: AtomicU64,
    pub name: String,
    pub tracking: Option<Tracking>,
    pub rest: T,
}

impl<T> ProfiledRwLock<T> {
    pub fn with_tracking(mut self) -> Self {
        self.tracking = Some(Tracking::new(&self.name));
        self
    }
}
