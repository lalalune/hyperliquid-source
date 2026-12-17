#![forbid(unsafe_code)]
//! RE-001 3906: rebuild of the node 115 named-launch wrapper at 0x5a79380 (base/src/lu.rs launch path).
//! The task payload types are size, niche and drop stand-ins. Only the wrapper body is claimed.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::task::{Context, Poll};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
use scheduled::Task;

/// A 168-byte awaited future with out-of-line drop glue.
pub struct Wait<const N: usize>([u64; N]);
impl<const N: usize> Drop for Wait<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}
impl<const N: usize> Future for Wait<N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        black_box(self);
        Poll::Pending
    }
}

/// 40-byte capture whose first words are non-null pointers, as at future offset 0xa8.
pub struct Capture {
    pub sender: Arc<[u64; 2]>,
    pub shared: Arc<u32>,
    pub words: [u64; 3],
}

#[inline(never)]
fn step(capture: &Capture, handle: &Arc<u64>, mode: u8) -> Wait<21> {
    black_box((capture, handle, mode));
    Wait([0; 21])
}

#[inline(never)]
fn handoff(name: &str, flag: bool, task: Task) {
    drop(black_box((name, flag, task)));
}
static INIT: Once = Once::new();
#[inline(always)]
fn start(name: &str, flag: bool, task: Task) {
    scheduled::launch(&INIT, name, flag, task, tokio::time::sleep, handoff);
}
#[inline]
pub fn spawn_named<F: Future<Output = ()> + Send + 'static>(name: &str, job: F) {
    start(name, true, Box::pin(job))
}

/// Rebuild of 0x5a79380. The async block captures handle, mode and capture in that order.
#[inline(never)]
pub fn spawn_override_fraction_updater(mode: u8, capture: Capture, handle: Arc<u64>) {
    spawn_named("override fraction updater", async move {
        let _ = &handle;
        let _ = &mode;
        let _ = &capture;
        loop {
            step(&capture, &handle, mode).await;
        }
    })
}

/// Further handoff callers, as in RE-001-node115-foundation-scheduled, keep the handoff and the
/// boxed-task drop glue out of line.
#[inline(never)]
fn incoming(input: (&str, Task, bool)) {
    let (name, task, flag) = input;
    start(name, flag, task)
}
#[inline(never)]
fn launch<F: Future<Output = ()> + Send + 'static>(name: &str, job: F) {
    start(name, true, Box::pin(job))
}
#[inline(never)]
fn optional(name: Option<&str>, task: Task) {
    scheduled::launch_optional(&INIT, name, task, tokio::time::sleep, handoff, |job| tokio::spawn(job));
}

fn main() {
    black_box(spawn_override_fraction_updater as *const ());
    black_box(optional as *const ());
    black_box(incoming as *const ());
    black_box(launch::<Wait<19>> as *const ());
    black_box(launch::<Wait<21>> as *const ());
}
