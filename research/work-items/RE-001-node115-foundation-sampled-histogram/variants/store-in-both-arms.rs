//! Sampled latency histogram: node #115 0x15494d0 (306 B), called once, from the info request handler 0x2e3ed10.
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;

use crate::histogram::Histogram;
use crate::sampler::one_in;

pub struct SampledHistogram {
    hist: Mutex<Histogram>,
    every: AtomicUsize,
}

impl SampledHistogram {
    pub fn new() -> Self {
        SampledHistogram { hist: Mutex::new(Histogram::new()), every: AtomicUsize::new(1) }
    }

    pub fn observe(&self, value: f64) {
        let every = self.every.load(Ordering::Relaxed);
        let n = NonZeroUsize::new(every / 2000).unwrap_or(NonZeroUsize::MIN);
        if !one_in(n) {
            return;
        }
        let mut h = self.hist.lock();
        h.observe(value, n.get());
        if let Some((new_every, count)) = h.last.take() {
            if count > 20000 || (every > 2000 && count < 200) {
                drop(h);
                self.every.store(new_every, Ordering::Relaxed);
            } else {
                self.every.store(new_every, Ordering::Relaxed);
            }
        }
    }
}
