#![forbid(unsafe_code)]
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Once;
use std::task::{Context, Poll};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../src/node115-base/src/scheduled.rs"]
mod scheduled;
use scheduled::Task;
// Only size, alignment, and the ability to unwind on release are modeled.
struct TaskBody<const N: usize>([u64; N], fn(&[u64]));
impl<const N: usize> Drop for TaskBody<N> {
    #[inline(never)]
    fn drop(&mut self) {
        (self.1)(&self.0)
    }
}
impl<const N: usize> Future for TaskBody<N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        black_box(self);
        Poll::Pending
    }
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
    scheduled::launch_optional(&INIT, name, task, tokio::time::sleep, handoff, |job| {
        tokio::spawn(job)
    });
}

fn main() {
    black_box(optional as *const ());
    fn retain<F: Future>(_: &F) {
        black_box(F::poll as *const ());
    }
    retain(&scheduled::wait(1.0, tokio::time::sleep));
    black_box(incoming as *const ());
    black_box(launch::<TaskBody<19>> as *const ());
    black_box(launch::<TaskBody<21>> as *const ());
    black_box(launch::<TaskBody<307>> as *const ());
    black_box(launch::<TaskBody<857>> as *const ());
    black_box(launch::<TaskBody<79>> as *const ());
}
