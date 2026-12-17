#![forbid(unsafe_code)]
//! RE-001 3906: rebuild of the node 115 named-launch wrapper at 0x5a7b160 (base/src/lu.rs launch path).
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

/// 32-byte capture without a niche; it stays at future offset 0.
pub struct Head(pub [u64; 4]);
impl Drop for Head {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

/// 80-byte and 376-byte captures that start with a non-null pointer (offsets 0x50 and 0xa8).
pub struct Middle {
    pub shared: Arc<u8>,
    pub words: [u64; 9],
}
pub struct Tail {
    pub shared: Arc<u16>,
    pub words: [u64; 46],
}

/// A 48-byte awaited future with trivial drop glue.
pub struct Wait(pub [u64; 6]);
impl Future for Wait {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        black_box(self);
        Poll::Pending
    }
}

#[inline(never)]
fn step(head: &Head, middle: &Middle, tail: &Tail, flag: bool) -> Wait {
    black_box((head, middle, tail, flag));
    Wait([0; 6])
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

/// Rebuild of 0x5a7b160. The async block mentions head, tail, flag and middle in that order. The
/// counter is an 8-byte local held across the await (state-3 offset 0xa0).
#[inline(never)]
pub fn spawn_consensus_out_recver(tail: Tail, flag: bool, middle: Middle, head: Head) {
    spawn_named("consensus out_recver", async move {
        let _ = &head;
        let _ = &tail;
        let _ = &flag;
        let _ = &middle;
        let mut n: u64 = 0;
        loop {
            step(&head, &middle, &tail, flag).await;
            n += 1;
            black_box(n);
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
    black_box(spawn_consensus_out_recver as *const ());
    black_box(optional as *const ());
    black_box(incoming as *const ());
    black_box(launch::<Wait> as *const ());
}
