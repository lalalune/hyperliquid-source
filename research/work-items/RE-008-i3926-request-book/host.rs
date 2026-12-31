//! In-memory writer and counter models adapted from the registration probe. MIT.
use chrono::NaiveDateTime;
use std::hint::black_box;

// Synthetic writer using the RE-012-i3911-writer-drain layout.
// Labels are test identifiers. No files are opened.
use std::num::NonZeroI32;
use std::sync::atomic::AtomicBool;
pub static ENABLED: AtomicBool = AtomicBool::new(false);
#[repr(C)]
#[derive(Default)]
pub struct Stream {
    pub label: String,
    pub slots: [u64; 7],
}
#[repr(C)]
#[derive(Default)]
pub struct Writer {
    pub dir: String,
    pub guard: (String, [usize; 3]),
    pub stream: Option<Stream>,
    pub day: Option<NonZeroI32>,
    pub last: NaiveDateTime,
    pub hour: Option<u8>,
    pub extra: u8,
}
impl Writer {
    #[inline(never)]
    pub fn put<T>(&mut self, record: &T) -> NaiveDateTime {
        black_box(record as *const T);
        black_box(&mut *self);
        if self.guard.1[1] == 7 {
            panic!()
        }
        black_box(NaiveDateTime::MIN)
    }
}
#[inline(never)]
pub fn wall() -> NaiveDateTime {
    black_box(NaiveDateTime::MAX)
}
#[inline(never)]
pub fn rotate(l: &Writer, t: &NaiveDateTime) -> Option<(NonZeroI32, Option<u8>, String)> {
    black_box(t);
    l.day.map(|d| (d, l.hour, l.dir.clone()))
}
#[inline(never)]
pub fn open(label: String) -> Stream {
    Stream {
        label,
        ..Default::default()
    }
}
#[inline(never)]
pub fn flush(stream: &mut Stream) -> std::io::Result<()> {
    stream.slots[1] += 1;
    black_box(Ok(()))
}
/// Only the value 4 is used by the function under comparison; the names are placeholders.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Counter {
    A,
    B,
    C,
    D,
    Registered,
    F,
}

#[derive(Default)]
pub struct Counters {
    state: [u64; 4],
}

impl Counters {
    #[inline(never)]
    pub fn record(&mut self, counter: Counter, n: u64) {
        black_box((counter, n));
        black_box(&mut *self);
        self.state[0] += n;
    }
}

impl Counters {
    pub fn events(&self) -> u64 {
        self.state[0]
    }
}
pub mod cadence;
