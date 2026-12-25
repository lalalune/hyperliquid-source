//! The profiled lock of the fast engine.
use super::*;
use crate::{engine::Engine, state::Fast};
use std::{panic::Location, sync::{atomic::AtomicU64, Arc}};

/// Sampling of the times of a lock.
pub enum Sampling { Named(String), Always, Never }
pub enum WriteSampling { Named(String), Always, Never }
pub enum Name { Static(&'static str), Shared(Arc<u64>, u64) }
pub struct Tracker([u64; 4]);

/// Lock that measures its users, 0xb28 bytes.
#[repr(C)]
pub struct Raw<T> { a: P6, b: [u64; 38 - PART], tracker: Tracker, c: [u64; 172], value: T, d: u64 }
type FastLock = Raw<Engine<Box<Fast>>>;
impl FastLock {
    #[track_caller]
    pub fn new(value: Engine<Box<Fast>>, name: &str, read: Sampling, write: WriteSampling) -> Self {
        lock(value, name, read, write, Location::caller())
    }
    pub fn with_tracking(self) -> Self {
        tracking(self)
    }
    pub fn without_write_sampling(self) -> Self {
        unsampled(self)
    }
    #[track_caller]
    pub fn height(&self, name: &'static str) -> Arc<AtomicU64> {
        let name = Name::Static(name);
        scope(&self.tracker, self, name, false, Location::caller())
    }
    /// The other use of `scope`; without it the compiler drops the flag.
    #[track_caller]
    pub fn write_height(&self, name: Name) -> Arc<AtomicU64> {
        scope(&self.tracker, self, name, true, Location::caller())
    }
}
#[inline(never)]
fn lock(value: Engine<Box<Fast>>, name: &str, read: Sampling, write: WriteSampling, at: &'static Location<'static>) -> FastLock {
    take((value, name, read, write, at))
}
#[inline(never)]
fn tracking(lock: FastLock) -> FastLock {
    take(lock)
}
#[inline(never)]
fn unsampled(lock: FastLock) -> FastLock {
    black_box(1u8);
    take(lock)
}
#[inline(never)]
fn scope(tracker: &Tracker, lock: &FastLock, name: Name, write: bool, at: &'static Location<'static>) -> Arc<AtomicU64> {
    work(lock);
    black_box((tracker, lock, name, write, at));
    some()
}

/// The lock as the node uses it.
#[repr(transparent)]
pub struct Lock<T> { raw: Raw<T> }
const _: () = assert!(size_of::<Lock<Engine<Box<Fast>>>>() == 0xb28);
impl Lock<Engine<Box<Fast>>> {
    #[inline(always)]
    #[track_caller]
    pub fn new(value: Engine<Box<Fast>>, name: &str, read: Sampling, write: WriteSampling) -> Self {
        Lock { raw: Raw::new(value, name, read, write) }
    }
    #[inline(always)]
    pub fn with_tracking(mut self) -> Self {
        self.raw = self.raw.with_tracking();
        self
    }
    #[inline(always)]
    pub fn without_write_sampling(mut self) -> Self {
        self.raw = self.raw.without_write_sampling();
        self
    }
    #[inline(always)]
    #[track_caller]
    pub fn height(&self, name: &'static str) -> Arc<AtomicU64> {
        self.raw.height(name)
    }
}
