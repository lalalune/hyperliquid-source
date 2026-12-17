use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::runtime::Handle;
#[repr(C)]
struct Waiting {
    handle: Handle,
    timer: TimerSlot,
}
struct TimerSlot {
    _storage: [u64; 12],
}
extern "Rust" {
    fn start(interval: Duration) -> Waiting;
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
async fn wait(interval: Duration) {
    unsafe { start(interval) }.await;
}
include!("layers.rs");
