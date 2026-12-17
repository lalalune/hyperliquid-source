use std::{
    future::Future,
    task::{Context, Poll},
    time::Duration,
};
#[cfg(not(test))]
mod runtime {
    use super::*;
    use std::pin::Pin;
    use tokio::runtime::Handle;
    #[repr(C)]
    pub(super) struct Waiting {
        handle: Handle,
        timer: TimerSlot,
    }
    struct TimerSlot {
        _storage: [u64; 12],
    }
    unsafe extern "Rust" {
        #[track_caller]
        pub(super) fn start(interval: Duration) -> Waiting;
        fn drive(task: &mut Waiting, cx: &mut Context<'_>) -> Poll<()>;
        fn cancel(slot: &mut TimerSlot);
    }
    #[inline(never)]
    fn release_timer(slot: &mut TimerSlot) {
        unsafe { cancel(slot) }
    }
    impl Drop for TimerSlot {
        fn drop(&mut self) {
            release_timer(self)
        }
    }
    impl Future for Waiting {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            unsafe { drive(&mut self, cx) }
        }
    }
}
use runtime::start;
#[cfg(test)]
#[path = "tests.rs"]
mod runtime;
fn wait(interval: f64) -> impl Future<Output = ()> {
    async move {
        unsafe { start(Duration::from_secs_f64(interval)) }.await;
    }
}
async fn delay(seconds: f64) {
    match &seconds {
        0.0 => (),
        value => wait(*value).await,
    }
}

pub async fn companion() {
    delay(600.0).await;
}

pub fn erase(seconds: f64) -> Box<dyn std::future::Future<Output = ()>> {
    Box::new(async move {
        loop {
            delay(seconds).await;
        }
    })
}
pub fn other() -> Box<dyn std::future::Future<Output = ()>> {
    Box::new(companion())
}
