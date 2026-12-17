#[unsafe(no_mangle)]
pub fn timer_new(seconds: f64) -> Timer<Sleep> {
    Timer::new(seconds)
}

#[path = "../../../allocator.rs"]
mod allocator;

#[path = "../../../timer.rs"]
mod timer;
use std::time::Duration;
use timer::{Schedule, Timer};

#[repr(C)]
pub struct Sleep([u64; 14]);
unsafe extern "Rust" {
    fn tokio_time_sleep_stub(dur: Duration, loc: &'static std::panic::Location<'static>) -> Sleep;
    fn drop_sleep_opaque(p: *mut Sleep);
}
impl Drop for Sleep {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_sleep_opaque(self) }
    }
}
impl Schedule for Sleep {
    #[inline(always)]
    #[track_caller]
    fn sleep(dur: Duration) -> Self {
        unsafe { tokio_time_sleep_stub(dur, std::panic::Location::caller()) }
    }
}
