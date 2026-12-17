//! Comparison layout for the external observer constructor at 0x1548bb0.
//! Opaque fields only fix the 608-byte stride, drop glue and the offsets
//! written by callers: the optional secondary at +0 and the flag at +0x25c.
use std::collections::VecDeque;

#[repr(C)]
pub struct Observer {
    pub secondary: Option<f64>,
    state: [u64; 3],
    name: String,
    q: VecDeque<f64>,
    r: Vec<f64>,
    counts: [u64; 2],
    sum: f64,
    maximum: f64,
    first: Option<node115_base::daily_liner::DailyLiner>,
    second: Option<node115_base::daily_liner::DailyLiner>,
    other: [u64; 8],
    limit: u64,
    tail: [u64; 3],
    word: u32,
    pub alert: bool,
}

impl Observer {
    pub fn create(threshold: f64, name: &str) -> Self {
        node115_observer_create(0, threshold, name)
    }
}

/// Exported so LLVM keeps the mode, threshold and name arguments.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn node115_observer_create(mode: u32, threshold: f64, name: &str) -> Observer {
    std::hint::black_box((mode, threshold));
    std::hint::black_box(Observer {
        secondary: None,
        state: [0; 3],
        name: name.to_owned(),
        q: VecDeque::new(),
        r: Vec::new(),
        counts: [0; 2],
        sum: 0.0,
        maximum: 0.0,
        first: None,
        second: None,
        other: [0; 8],
        limit: 1000,
        tail: [0; 3],
        word: 0,
        alert: false,
    })
}

const _: () = {
    assert!(std::mem::size_of::<Observer>() == 0x260);
    assert!(std::mem::offset_of!(Observer, name) == 0x28);
    assert!(std::mem::offset_of!(Observer, first) == 0x98);
    assert!(std::mem::offset_of!(Observer, second) == 0x148);
    assert!(std::mem::offset_of!(Observer, limit) == 0x238);
    assert!(std::mem::offset_of!(Observer, alert) == 0x25c);
};
/// The by-value builder shared by the constructor and the compute closure.
/// Returning the argument prevents the return-place rename.
pub fn alerting(threshold: f64, name: &str, alert: f64) -> Observer {
    Observer::create(threshold, name).with_alert(alert)
}

impl Observer {
    pub fn with_alert(mut self, alert: f64) -> Self {
        self.secondary = Some(alert);
        self.alert = true;
        self
    }
}

/// The sampler 0x1562120: remainder of a full-width thread-local draw.
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    rand::random::<usize>() % divisor.get() == 0
}

impl Observer {
    pub fn with_secondary(mut self, secondary: f64) -> Self {
        self.secondary = Some(secondary);
        self
    }

    pub fn alerting_on(mut self) -> Self {
        self.alert = true;
        self
    }
}
