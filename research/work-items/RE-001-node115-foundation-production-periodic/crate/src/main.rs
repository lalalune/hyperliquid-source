#![forbid(unsafe_code)]
//! RE-001 #3906: rebuild of the node #115 periodic monitor future poll at 0x15d5b00
//! (`base/src/production.rs:125:61`), using `src/node115-base/src/scheduled.rs` directly.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Once;
use std::task::{Context, Poll};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../../src/node115-base/src/scheduled.rs"]
mod scheduled;

#[inline(never)]
fn check_disk_and_secrets() {
    black_box(1u64);
}

#[inline(never)]
fn touch_thread() {
    drop(std::thread::current());
}

static INIT: Once = Once::new();

#[inline(never)]
fn handoff(name: &str, flag: bool, task: scheduled::Task) {
    drop(black_box((name, flag, task)));
}

#[inline(always)]
fn start_named(name: &str, flag: bool, task: scheduled::Task) {
    scheduled::launch(&INIT, name, flag, task, tokio::time::sleep, handoff);
}

/// Rebuild of node #115 `0x15d5b00..0x15d5cae` (430 B, `base/src/production.rs:125:61`).
pub async fn monitor_disk_and_api_secrets() {
    loop {
        drop(std::thread::spawn(check_disk_and_secrets));
        scheduled::wait(600.0, tokio::time::sleep).await;
    }
}

/// Sibling caller of `std::thread::spawn` and `scheduled::wait` keeps both out-of-line
/// with the same ThinLTO CGU grouping as node #115.
async fn aux_periodic() {
    loop {
        std::thread::spawn(|| check_disk_and_secrets());
        scheduled::wait(600.0, tokio::time::sleep).await;
    }
}

#[inline(never)]
fn start_monitors() {
    start_named(
        "monitor disk and api_secrets",
        true,
        Box::pin(monitor_disk_and_api_secrets()),
    );
    start_named("aux", true, Box::pin(aux_periodic()));
}

#[inline(never)]
fn poll_any(mut fut: Pin<&mut (dyn Future<Output = ()> + Send)>, cx: &mut Context<'_>) -> Poll<()> {
    fut.as_mut().poll(cx)
}

#[inline(never)]
fn another_wait_caller(s: f64, cx: &mut Context<'_>) -> Poll<()> {
    let mut f = std::pin::pin!(scheduled::wait(s, tokio::time::sleep));
    f.as_mut().poll(cx)
}

fn main() {
    black_box(start_monitors as *const ());
    black_box(touch_thread as *const ());
    black_box(poll_any as *const ());
    black_box(another_wait_caller as *const ());
}
