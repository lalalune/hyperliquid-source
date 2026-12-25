//! Everything outside the reading crate: call boundaries, plain functions that arrive at link time and types they share.
//! Bodies marked as placeholders carry no claim; only types and linkage matter.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::{
    any::Any,
    hint::black_box,
    num::NonZeroUsize,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

/// Lock call site. #115 names the type `CodeLocation` in its lock diagnostics.
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

#[repr(C)]
pub struct Tracking {
    pub samples: [u64; 30],
    /// Time at which a writer began to wait, in nanoseconds after the origin; zero when none waits.
    pub writer: AtomicU64,
    pub origin: Instant,
}

/// Nanoseconds since the tracking origin. Like `overlap` a plain function: the reading crate is simplified with a call here,
/// and the body arrives at link time.
pub fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}

/// Part of a tracked read that overlapped a waiting writer.
pub fn overlap(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = t.writer.load(Ordering::Relaxed);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}

/// Placeholder.
#[inline(never)]
pub fn sample_one_in(divisor: NonZeroUsize) -> bool {
    black_box(divisor.get()) == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| black_box(Mode { opaque: [0; 9], tag: 0 }));

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

/// Placeholder.
#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: CodeLocation, overlap: f64) {
    black_box((samples, &mut site, overlap));
}

pub type Address = [u8; 20];

/// Refusal of an action or query: 0x70 bytes, 16-byte alignment, tags 0..=0x1a1 in a leading u16. The payloads are stand-ins; they
/// only make the release large enough to stay a function of its own.
#[repr(u16)]
pub enum ActionError {
    Words([u128; 6]) = 0,
    Text(String) = 1,
    Texts(String, String) = 2,
    Owned(Box<dyn Any>) = 3,
    List(Vec<String>) = 4,
    Three(String, String, String) = 5,
    Lists(Vec<u64>, Vec<String>) = 6,
    BadMarket = 0xfa,
    BadOutcome = 0xfd,
    Settled = 0xff,
    Last = 0x1a1,
}

/// Placeholder: true when a market is not open to a query.
#[inline(never)]
pub fn closed(classes: &[u64; 1], market: usize) -> bool {
    black_box((classes, market));
    black_box(true)
}

/// 0x50-byte question, and the 0x58-byte description made from it.
pub struct Question {
    pub name: String,
    pub text: String,
    pub rest: [u64; 4],
}
pub struct Description {
    pub name: String,
    pub text: String,
    pub owned: Box<dyn Any>,
    pub rest: [u64; 3],
}
/// Placeholder.
#[inline(never)]
pub fn describe(question: &Question, id: u64) -> Description {
    black_box((question, id));
    assert!(black_box(true));
    black_box(None).unwrap()
}

/// 0x68-byte settlement.
pub struct Settlement {
    pub text: String,
    pub rest: [u64; 10],
}
#[repr(C)]
pub struct Outcomes {
    pub settled: IndexMap<u64, Settlement>,
    pub pad: [u64; 7],
    pub all: Vec<[u64; 4]>,
}
impl Outcomes {
    fn settlement(&self, id: u64) -> Result<(), ActionError> {
        if self.settled.contains_key(&id) { Ok(()) } else { Err(ActionError::BadOutcome) }
    }
    /// A known outcome without a settlement.
    pub fn check(&self, id: u64) -> Result<(), ActionError> {
        if id as usize >= self.all.len() {
            return Err(ActionError::BadOutcome);
        }
        if self.settlement(id).is_ok() {
            return Err(ActionError::Settled);
        }
        Ok(())
    }
}
