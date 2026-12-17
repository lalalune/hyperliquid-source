//! #115 0x4eca5d0, construction shared by both consensus timers.
use std::pin::Pin;
use std::time::Duration;

/// Construct the scheduled operation at the timer's call site.
pub trait Schedule: Sized {
    #[track_caller]
    fn sleep(duration: Duration) -> Self;
}

/// The initial byte is zero. Its later transitions belong to the poller.
pub struct Timer<S> {
    pub duration: Duration,
    pub sleep: Pin<Box<S>>,
    pub flag: bool,
}

impl<S: Schedule> Timer<S> {
    /// Converts the timeout before scheduling. Invalid seconds panic before the callback.
    #[inline(always)]
    #[track_caller]
    pub fn new(seconds: f64) -> Self {
        let duration = Duration::from_secs_f64(seconds);
        let sleep = Box::pin(S::sleep(duration));
        Self {
            duration,
            sleep,
            flag: false,
        }
    }
}
