//! Stand-in for the 176-byte daily writer. Only its size, its niche and an
//! out-of-line release (0x154f790) matter to the constructor.
use std::hint::black_box;

struct Registration(String);

impl Drop for Registration {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

struct Writer {
    _buffer: Vec<u8>,
    state: [u64; 3],
}

impl Drop for Writer {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.state);
    }
}

#[repr(C)]
pub struct DailyLiner {
    _directory: String,
    _registration: Registration,
    _times: [u64; 3],
    _stream: Option<Writer>,
    _rest: [u64; 7],
}

const _: () = assert!(size_of::<Option<DailyLiner>>() == 0xb0);

/// Further users of the release, which keep it out of line.
#[inline(never)]
pub fn release(first: Option<DailyLiner>, second: &mut Option<DailyLiner>) {
    drop(first);
    *second = None;
}
