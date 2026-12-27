//! base/src/lu.rs: task launch and the f64-second delay.
use std::{future::Future, hint::black_box, pin::Pin, sync::Once, time::Duration};
pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;
/// 0x64f03d8.
static INIT: Once = Once::new();
#[inline(never)]
fn install_hook() { black_box(1u64); }
/// 0x15d6730, 1,733 bytes; only its arguments are modelled.
#[inline(never)]
fn spawn_forever(name: &str, critical: bool, task: Task) { black_box((name, critical, task)); }
/// Not generic: compiled once in this crate and imported by ThinLTO, so the once cell, its closure table and its
/// Location are shared by every caller, as at 0x64f03d8, 0x6401200 and 0x6401480.
pub fn spawn_boxed(name: &str, critical: bool, task: Task) {
    INIT.call_once(|| install_hook());
    spawn_forever(name, critical, task)
}
#[inline]
pub fn spawn<F: Future<Output = ()> + Send + 'static>(name: &str, critical: bool, task: F) { spawn_boxed(name, critical, Box::pin(task)) }
fn wait(seconds: f64) -> impl Future<Output = ()> { async move { tokio::time::sleep(Duration::from_secs_f64(seconds)).await; } }
pub async fn delay(seconds: f64) {
    match &seconds {
        0.0 => (),
        value => wait(*value).await,
    }
}
