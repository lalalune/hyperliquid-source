//! Node 115 restart backoff on first entry to the delay future.
pub mod budget;
pub mod child;
pub mod completion;
pub mod detach;
pub mod output;
pub mod readiness;
pub mod spawn;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub enum WaitPlan {
    /// The future finishes without constructing a timer.
    Immediate,
    /// Arguments supplied to the timer constructor, including rounded zero.
    Timer(Duration),
    /// Native duration conversion takes the out-of-range path.
    OutOfRange,
}

/// `counter` is the already updated word at frame offset 0xb0. `cap` is
/// the binary64 stored at 0xa8. The normal initialization path supplies 30.
pub fn delay_seconds(counter: u64, cap: f64) -> f64 {
    // The native powi helper raises exactly 2 to a nonnegative i32 exponent.
    // Every binary64 power through 2^1023 is exact, and all larger ones overflow.
    let power = if counter <= 1023 {
        f64::from_bits((counter + 1023) << 52)
    } else {
        f64::INFINITY
    };
    // The caller selects power for an unordered cap, caps the result before
    // subtracting one, and maps a sign bit or all-ones exponent to positive zero.
    let seconds = power.min(cap) - 1.0;
    if seconds.is_sign_negative() || !seconds.is_finite() {
        0.0
    } else {
        seconds
    }
}

/// The native zero fast path precedes rounding to a whole nanosecond.
pub fn first_wait(counter: u64, cap: f64) -> WaitPlan {
    let seconds = delay_seconds(counter, cap);
    if seconds == 0.0 {
        return WaitPlan::Immediate;
    }
    match Duration::try_from_secs_f64(seconds) {
        Ok(duration) => WaitPlan::Timer(duration),
        Err(_) => WaitPlan::OutOfRange,
    }
}

/// Drive the restart wait with a caller-supplied timer constructor. The native
/// poll at 0x2a90a50 keeps the same timer pinned across pending returns.
/// Dropping the suspended wait cancels it by dropping that timer in place.
///
/// Like the native conversion, this panics for a finite delay outside Duration.
pub async fn wait<T: Future<Output = ()>>(
    counter: u64,
    cap: f64,
    start: impl FnOnce(Duration) -> T,
) {
    let seconds = delay_seconds(counter, cap);
    if seconds != 0.0 {
        start(Duration::from_secs_f64(seconds)).await;
    }
}

/// From ready receive through the message cleanup at 0x2af01fc.
/// Supply a non-panicking release effect for the formatted message.
/// A timer panic unwinds through the live message guard at 0x2af04ef.
pub async fn restart_after_receive<T: Future<Output = ()>>(
    counters: &mut node115_restart_threshold::Counters,
    input: node115_restart_threshold::ReadyInputs,
    cap: f64,
    release: impl FnOnce(),
    start: impl FnOnce(Duration) -> T,
) {
    struct Message<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Message<F> {
        fn release(&mut self) {
            if let Some(release) = self.0.take() {
                release();
            }
        }
    }
    impl<F: FnOnce()> Drop for Message<F> {
        fn drop(&mut self) {
            self.release();
        }
    }

    let mut message = Message(input.message_allocated.then_some(release));
    let live = counters.begin_wait(input, || message.release());
    debug_assert_eq!(message.0.is_some(), live && input.message_allocated);
    wait(counters.at_b0, cap, start).await;
}

/// Transfer the formatted value at +0xf0 into the receive child after
/// sampling +0x110. The child owns it across suspended polls (state 3).
/// Model the nullable ready word by an optional drop effect. The clock
/// and child constructor are supplied, as are the later config results.
/// None denotes the same invalid packed day as ReadyInputs::from_stamps.
pub async fn timed_receive<P, R, F: Future<Output = Option<R>>>(
    payload: P,
    mut clock: impl FnMut() -> node115_restart_threshold::RestartStamp,
    receive: impl FnOnce(P) -> F,
    setting: u64,
    message_allocated: bool,
) -> Option<node115_restart_threshold::ReadyInputs> {
    let start = clock();
    let result = receive(payload).await;
    drop(result);
    node115_restart_threshold::ReadyInputs::from_stamps(start, clock(), setting, message_allocated)
}

/// A successful clock sample or deadline, with normalized nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockTime {
    seconds: i64,
    nanos: u32,
}

impl ClockTime {
    pub fn new(seconds: i64, nanos: u32) -> Option<Self> {
        (nanos < 1_000_000_000).then_some(Self { seconds, nanos })
    }

    pub fn parts(self) -> (i64, u32) {
        (self.seconds, self.nanos)
    }

    fn after(self, delay: Duration) -> Option<Self> {
        let seconds = self.seconds.checked_add_unsigned(delay.as_secs())?;
        let nanos = self.nanos + delay.subsec_nanos();
        Some(Self {
            seconds: seconds.checked_add(i64::from(nanos / 1_000_000_000))?,
            nanos: nanos % 1_000_000_000,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Deadline {
    Immediate,
    At(ClockTime),
    DurationOutOfRange,
    /// Even the replacement deadline overflowed (native panic path).
    InstantOverflow,
}

impl WaitPlan {
    /// Resolve a first wait up to the timer driver lookup. The caller supplies
    /// successful monotonic clock reads in the order requested by the constructor.
    pub fn deadline(&self, mut now: impl FnMut() -> ClockTime) -> Deadline {
        match self {
            Self::Immediate => Deadline::Immediate,
            Self::OutOfRange => Deadline::DurationOutOfRange,
            Self::Timer(delay) => {
                // 0x5cf21b6 reads the clock again on either seconds or carry overflow.
                let fallback = Duration::from_secs(946_080_000);
                now()
                    .after(*delay)
                    .or_else(|| now().after(fallback))
                    .map_or(Deadline::InstantOverflow, Deadline::At)
            }
        }
    }
}
