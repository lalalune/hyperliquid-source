//! Stand-ins for the parts of the node that live in other crates. MIT.
use std::{
    hint::black_box,
    sync::{Arc, LazyLock},
};

/// 0x360 bytes, built by one out-of-line function in the node. Its release can unwind: the node calls
/// through a table there (0x2dff958), hence the shared trait object.
#[derive(Default)]
pub struct Limits {
    names: [Vec<String>; 3],
    shared: Option<Arc<dyn Send + Sync>>,
    counters: [[u64; 32]; 3],
    last: u64,
}
impl Limits {
    #[inline(never)]
    pub fn new() -> Self {
        black_box(Self::default())
    }
}

/// Forced once while the router is built. The value is not read there.
static STARTED: LazyLock<[u64; 3]> = LazyLock::new(|| black_box([1, 2, 3]));
pub fn start() {
    LazyLock::force(&STARTED);
}

/// A field with its own release.
#[derive(Default)]
pub struct Slot(String);
impl Drop for Slot {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

/// 0x2d8 bytes. The constructor takes its caller location.
#[derive(Default)]
pub struct Lock<T> {
    value: T,
    names: [Slot; 6],
    state: [[u64; 24]; 3],
    kind: u8,
}
impl<T: Default> Lock<T> {
    #[track_caller]
    pub fn new(value: T) -> Self {
        let place = std::panic::Location::caller();
        let mut lock = Self::default();
        lock.value = value;
        for (at, slot) in lock.names.iter_mut().enumerate() {
            slot.0 = format!("{}/{at}", black_box(place));
        }
        for (at, row) in lock.state.iter_mut().enumerate() {
            row[at] = black_box(place.line() as u64) + at as u64;
        }
        lock
    }
}
