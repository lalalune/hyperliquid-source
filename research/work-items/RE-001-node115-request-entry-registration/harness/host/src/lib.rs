//! Stand-ins for two functions that the node keeps out of line: the line writer and the event counters. MIT.
use chrono::NaiveDateTime;
use std::hint::black_box;

pub struct Writer {
    state: [u64; 21],
}

impl Writer {
    #[inline(never)]
    pub fn put<T>(&mut self, record: &T) -> NaiveDateTime {
        black_box(record as *const T);
        black_box(&mut *self);
        if self.state[1] == 7 {
            panic!()
        }
        black_box(NaiveDateTime::MIN)
    }
}

/// Only the value 4 is used by the function under comparison; the names are placeholders.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Counter { A, B, C, D, Registered, F }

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
