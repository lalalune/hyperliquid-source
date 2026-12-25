//! Offline-only type retention for the task::spawn comparison.
use std::{convert::Infallible, future::Future, hint::black_box, mem::size_of, time::Duration};

use tokio::{sync::oneshot::Receiver, task::JoinHandle};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The job from RE-002-i3929-p01-tokio-task-core, with its same two nested waits.
async fn wait(delay: Duration) {
    tokio::time::sleep(delay).await;
}

async fn later(millis: u64) {
    wait(Duration::from_millis(millis)).await;
}

fn job(
    name: String,
    delay: Duration,
    receiver: Receiver<String>,
) -> impl Future<Output = Infallible> {
    async move {
        let result = receiver.await;
        later(delay.as_secs()).await;
        let _ = black_box((&name, &result));
        panic!("probe");
    }
}

// The remaining probes keep a payload across one receive. The sequence
// number in the second form is consumed before suspension.
async fn read<const N: usize>(rx: Receiver<()>, buf: [usize; N]) {
    let _ = rx.await;
    black_box(&buf);
}

async fn read_numbered<const N: usize>(rx: Receiver<()>, buf: [usize; N], sequence: usize) {
    black_box(sequence);
    let _ = rx.await;
    black_box(&buf);
}

#[inline(always)]
#[track_caller]
fn spawn<const BYTES: usize, T: Future + Send + 'static>(task: T) -> JoinHandle<T::Output>
where
    T::Output: Send + 'static,
{
    const { assert!(size_of::<T>() == BYTES) };
    tokio::spawn(task)
}

#[inline(never)]
#[track_caller]
fn receive<const N: usize, const BYTES: usize>(
    rx: Receiver<()>,
    buf: [usize; N],
) -> JoinHandle<()> {
    spawn::<BYTES, _>(read(rx, buf))
}

#[inline(never)]
#[track_caller]
fn numbered<const N: usize, const BYTES: usize>(
    rx: Receiver<()>,
    buf: [usize; N],
    sequence: usize,
) -> JoinHandle<()> {
    spawn::<BYTES, _>(read_numbered(rx, buf, sequence))
}

#[inline(never)]
#[track_caller]
fn fire(name: String, delay: Duration, receiver: Receiver<String>) -> JoinHandle<Infallible> {
    spawn::<232, _>(job(name, delay, receiver))
}

fn main() {
    black_box(fire as fn(_, _, _) -> _);
    black_box(numbered::<3, 80> as fn(_, _, _) -> _);
    black_box(receive::<6, 120> as fn(_, _) -> _);
    black_box(receive::<8, 152> as fn(_, _) -> _);
    black_box(numbered::<10, 192> as fn(_, _, _) -> _);
    black_box(receive::<39, 648> as fn(_, _) -> _);
}
