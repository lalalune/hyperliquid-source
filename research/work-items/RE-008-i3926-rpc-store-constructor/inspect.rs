//! MIT. Observer field layout based on the RE-001 foundation lock observer
//! and bucket-run probes. The crate's actual lazy file writer is included
//! verbatim. These ownership witnesses are compiled and never run.
#![allow(dead_code)]
include!("alloc.rs");
mod io {
    include!("liner.rs");
}
use io::Liner;
use node115_base::{cadence::FlushGate, registration::Registration};
#[repr(C)]
pub struct RecordWriter {
    stream: Liner,
    gate: FlushGate,
}
// Only the owned fields and the positions of the other data are known.
// The final 24 bytes are never interpreted as a date by this probe.
pub struct DailyLiner {
    stream: Option<RecordWriter>,
    directory: String,
    registration: Registration,
    dates: [u32; 4],
    hour: Option<u8>,
    extra_flush: u8,
}
const _: () = {
    assert!(size_of::<DailyLiner>() == 176);
    assert!(std::mem::offset_of!(DailyLiner, directory) == 0);
    assert!(std::mem::offset_of!(DailyLiner, registration) == 24);
    assert!(std::mem::offset_of!(DailyLiner, stream) == 72);
    assert!(std::mem::offset_of!(DailyLiner, dates) == 152);
};
use rustc_hash::FxHashMap;
use std::cell::UnsafeCell;
// Each word preceding an UnsafeCell stands for lock storage. Release
// order is local observer, table, then callback (stored at offset zero).
pub struct Tail {
    pub pad: u64,
    pub local: UnsafeCell<LocalObserver>,
    pub more: u64,
    pub table: UnsafeCell<FxHashMap<[u8; 20], Observer>>,
    pub other: u64,
    pub callback: Box<dyn Send + Sync>,
}
const _: () = {
    assert!(std::mem::offset_of!(Tail, callback) == 0);
    assert!(std::mem::offset_of!(Tail, local) == 24);
    assert!(std::mem::offset_of!(Tail, table) == 640);
};
#[repr(C)]
pub struct Data {
    pub secondary: Option<f64>,
    pub state: [u64; 3],
    pub name: String,
    pub q: std::collections::VecDeque<f64>,
    pub r: Vec<f64>,
    pub counts: [u64; 2],
    pub sum: f64,
    pub maximum: f64,
    pub first: Option<DailyLiner>,
    pub second: Option<DailyLiner>,
    pub other: [u64; 8],
}
#[repr(C)]
pub struct Observer {
    pub data: Data,
    pub limit: u64,
    pub tail: [u64; 4],
}

const _: () = {
    assert!(size_of::<Tail>() == 680);
    assert!(size_of::<Observer>() == 608);
};

// The rest of this file gives the compiler more than one use of the
// cleanup routines. It makes no claims about those other users in #115.
#[no_mangle]
pub fn retain() {
    std::hint::black_box((
        std::ptr::drop_in_place::<std::cell::UnsafeCell<FxHashMap<[u8; 20], Observer>>>
            as *const (),
        std::ptr::drop_in_place::<Vec<Observer>> as *const (),
        std::ptr::drop_in_place::<std::sync::Arc<Observer>> as *const (),
        std::ptr::drop_in_place::<Vec<FxHashMap<[u8; 20], Observer>>> as *const (),
        std::ptr::drop_in_place::<Tail> as *const (),
        std::ptr::drop_in_place::<Option<DailyLiner>> as *const (),
        std::ptr::drop_in_place::<FxHashMap<[u8; 20], Observer>> as *const (),
        std::ptr::drop_in_place::<std::io::Error> as *const (),
    ));
}
// Same owned fields and offsets. Keep the table's value and the
// inline observation distinct so only the latter expands here.
#[repr(C)]
pub struct LocalObserver {
    pub secondary: Option<f64>,
    pub state: [u64; 3],
    pub name: String,
    pub q: std::collections::VecDeque<f64>,
    pub r: Vec<f64>,
    pub counts: [u64; 2],
    pub sum: f64,
    pub maximum: f64,
    pub first: Option<DailyLiner>,
    pub second: Option<DailyLiner>,
    pub other: [u64; 13],
}

#[no_mangle]
pub fn submit_observers(a: Observer, b: Observer, c: Observer) {
    drop((a, b, c))
}

#[no_mangle]
pub fn release_observers(a: Option<Observer>, b: Result<Observer, Observer>, c: Observer) {
    drop((a, b, c))
}

#[no_mangle]
pub fn release_maps(a: FxHashMap<[u8; 20], Observer>, b: FxHashMap<[u8; 20], Observer>) {
    drop((a, b))
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<LocalObserver>() == 608);
    assert!(offset_of!(LocalObserver, first) == 0x98);
    assert!(offset_of!(LocalObserver, second) == 0x148);
    assert!(offset_of!(Data, first) == 0x98);
    assert!(offset_of!(Data, second) == 0x148);
    assert!(size_of::<(Observer, [u8; 20])>() == 632);
};
