//! RE-009 #3923. Ownership at the node #115 catch-up constructor.
//! Opaque calls represent the registration, state destructors and first end step.
#![allow(dead_code)]

include!("../RE-009-node115-abci-maintenance-thread/probe/alloc.rs");
#[path = "../RE-001-engine-cleanup-38f92a0/engine.rs"]
mod tracking;
use std::mem::{ManuallyDrop, offset_of};
use std::num::NonZeroI32;
use std::sync::{Arc, atomic::AtomicU64};

type Track = Option<tracking::Tagged>;
struct Registration([u64; 6]);

#[repr(C)]
struct Storage {
    tracking: Track,
    registration: Registration,
}

// The contents of these rows and the rest of the exchange are opaque here.
// Model two owned vectors with the observed strides in 0x2e02d90.
struct Row<const N: usize>([u64; N]);
#[repr(C)]
struct Exchange {
    prefix: [u64; 5],
    height: u64,
    before_lists: [u64; (0x3ac0 - 0x30) / 8],
    large: Vec<Row<64>>,
    small: Vec<Row<36>>,
    tail: [u64; (0x42c8 - 0x3af0) / 8],
}

struct Input {
    tracking: ManuallyDrop<Track>,
    state: Box<Exchange>,
    height: Arc<AtomicU64>,
    first: bool,
    daily: bool,
}
struct Engine {
    state: Box<Exchange>,
    first: bool,
    height: Arc<AtomicU64>,
    storage: Storage,
    time: (NonZeroI32, u32, u32),
    daily: bool,
}

#[repr(C)]
struct Snapshot {
    strings: [String; 2],
    field: u64,
    height: u64,
    l1: [u8; 32],
    abci: [u8; 32],
}

const _: () = {
    assert!(size_of::<Exchange>() == 0x42c8 && offset_of!(Exchange, height) == 0x28);
    assert!(offset_of!(Exchange, large) == 0x3ac0 && offset_of!(Exchange, small) == 0x3ad8);
    assert!(size_of::<Track>() == 0x420 && size_of::<Storage>() == 0x450);
    assert!(size_of::<Input>() == 0x438 && size_of::<Engine>() == 0x470);
    assert!(offset_of!(Input, tracking) == 0 && offset_of!(Input, state) == 0x420);
    assert!(offset_of!(Input, height) == 0x428 && offset_of!(Input, first) == 0x430);
    assert!(offset_of!(Input, daily) == 0x431 && offset_of!(Engine, storage) == 0);
    assert!(offset_of!(Engine, state) == 0x450 && offset_of!(Engine, height) == 0x458);
    assert!(offset_of!(Engine, time) == 0x460 && offset_of!(Engine, first) == 0x46c);
    assert!(offset_of!(Engine, daily) == 0x46d && size_of::<Option<Snapshot>>() == 128);
    assert!(offset_of!(Snapshot, height) == 56 && offset_of!(Snapshot, abci) == 96);
};

#[cfg(not(test))]
unsafe extern "Rust" {
    // Consumes the input in place even if it unwinds.
    fn register_engine(tracking: &mut ManuallyDrop<Track>) -> Storage;
    safe fn startup_step(engine: &mut Engine) -> Option<Snapshot>;
    safe fn shutdown(state: &mut Exchange);
    safe fn release_row(row: &mut [u64]);
    safe fn unregister(token: &mut Registration);
}

impl Drop for Registration {
    fn drop(&mut self) {
        unregister(self)
    }
}
impl Drop for Exchange {
    fn drop(&mut self) {
        shutdown(self)
    }
}
impl<const N: usize> Drop for Row<N> {
    fn drop(&mut self) {
        release_row(&mut self.0)
    }
}

#[inline(never)]
fn step(engine: &mut Engine) -> Option<Snapshot> {
    startup_step(engine)
}

#[unsafe(no_mangle)]
fn initial(mut input: Input) -> Engine {
    let Input {
        state,
        height,
        first,
        daily,
        ..
    } = input;
    let mut engine = Engine {
        state,
        first,
        height,
        // SAFETY: input is owned, and this is the unique use of its tracking slot.
        storage: unsafe { register_engine(&mut input.tracking) },
        time: (NonZeroI32::new(0xf6401a).unwrap(), 0, 0),
        daily,
    };
    drop(step(&mut engine));
    engine
}

#[cfg(not(test))]
fn main() {
    std::hint::black_box(up::release as fn(_));
    std::hint::black_box(std::ptr::drop_in_place::<Storage> as unsafe fn(*mut _));
    std::hint::black_box(initial as fn(_) -> _);
}

#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::*;
