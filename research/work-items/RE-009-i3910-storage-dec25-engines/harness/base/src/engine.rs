//! The fast and the slow engine.
use super::*;
use crate::{liner::*, state::*};
use std::{mem::offset_of, sync::{atomic::AtomicU64, Arc}};

/// Votes on the hashes of the state, 0x420 bytes.
#[repr(C)]
pub struct Digests {
    first: Option<u64>,
    second: Option<u64>,
    observer: Observer,
    quorum: Liner,
    hashes: Liner,
    votes: Store<u64, Owned>,
    own: Store<u32, Owned>,
}
const _: () = assert!(size_of::<Digests>() == 0x420 && size_of::<Option<Digests>>() == 0x420);

/// Kind of an engine with its registration, 0x450 bytes.
#[repr(C)]
pub struct Kind { digests: Option<Digests>, rest: [u64; 6] }
impl Kind {
    #[inline(never)]
    pub fn new(digests: Option<Digests>) -> Kind {
        take(digests)
    }
}

/// chrono's NaiveDateTime: a packed date, seconds and nanoseconds.
#[repr(C)]
pub struct Time { date: i32, time: OfDay }
#[repr(C)]
pub struct OfDay { seconds: u32, nanos: u32 }
impl Time {
    const EPOCH: Time = Time { date: (1970 << 13) | 0x1a, time: OfDay { seconds: 0, nanos: 0 } };
}

/// Engine in use, 0x470 bytes. The compiler orders the fields as in #115.
pub struct Engine<S> { state: S, stopped: bool, height: Arc<AtomicU64>, kind: Kind, time: Time, dirty: bool }
const _: () = {
    type E = Engine<Box<Fast>>;
    assert!(size_of::<E>() == 0x470 && offset_of!(E, kind) == 0 && offset_of!(E, state) == 0x450 && offset_of!(E, height) == 0x458);
    assert!(offset_of!(E, time) == 0x460 && offset_of!(E, stopped) == 0x46c && offset_of!(E, dirty) == 0x46d);
};
impl Engine<Box<Fast>> {
    #[inline]
    pub fn fast(state: Box<Fast>) -> Self {
        let height = Arc::new(AtomicU64::new(state.height()));
        Engine::with(state, height, None)
    }
    #[inline]
    fn with(state: Box<Fast>, height: Arc<AtomicU64>, digests: Option<Digests>) -> Self {
        let mut engine = Engine { state, stopped: false, height, kind: Kind::new(digests), time: Time::EPOCH, dirty: false };
        engine.publish();
        engine
    }
    pub fn publish(&mut self) {
        publish(self);
    }
}
#[inline(never)]
fn publish(engine: &mut Engine<Box<Fast>>) -> Option<(String, String)> {
    work(engine);
    black_box(engine);
    some()
}

/// Input of the slow engine, 0x438 bytes.
pub struct Slow { state: Box<State>, stopped: bool, pub recording: bool, height: Arc<AtomicU64>, digests: Option<Digests> }
const _: () = {
    assert!(size_of::<Slow>() == 0x438 && offset_of!(Slow, digests) == 0 && offset_of!(Slow, state) == 0x420);
    assert!(offset_of!(Slow, height) == 0x428 && offset_of!(Slow, stopped) == 0x430 && offset_of!(Slow, recording) == 0x431);
};
impl Slow {
    #[inline]
    pub fn new(state: Box<State>) -> Slow {
        let height = Arc::new(AtomicU64::new(state.height()));
        Slow { state, stopped: false, recording: false, height, digests: None }
    }
    /// The engine reports its height through the given counter and follows the votes on the state hashes.
    #[inline]
    pub fn tracked(mut self, height: Arc<AtomicU64>) -> Self {
        self.height = height;
        self.digests = Some({
            let last: (Option<u64>, Option<u64>) = Default::default();
            let votes = Store::new();
            let own = Store::new();
            let quorum = Liner::new("abci_digest_quorum").hourly();
            let hashes = Liner::new("abci_hashes").hourly();
            let mut observer = Observer::new(0, "vote_abci_digest", 2.5);
            observer.share = Some(0.25);
            Digests { first: last.0, second: last.1, votes, own, quorum, hashes, observer }
        });
        self
    }
    pub fn build(self) -> Engine<Box<State>> {
        slow(self)
    }
}
#[inline(never)]
fn slow(input: Slow) -> Engine<Box<State>> {
    take(input)
}

/// The slow engine behind its own lock, 0xb70 bytes.
#[repr(C)]
pub struct Shared { a: P7, b: [u64; 224 - PART], value: Engine<Box<State>> }
const _: () = assert!(size_of::<Shared>() == 0xb70);
impl Shared {
    #[inline(never)]
    pub fn new(value: Engine<Box<State>>, name: &str) -> Shared {
        take((value, name))
    }
}
