//! Retain Tokio spawn variants, never executed.
use std::{future::Future, hint::black_box, mem::size_of};
use tokio::task::JoinHandle;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(always)]
#[track_caller]
fn submit<T: Future + Send + 'static>(task: T) -> JoinHandle<T::Output>
where
    T::Output: Send + 'static,
{
    const { assert!(size_of::<T>() == 80) };
    tokio::spawn(task)
}

#[inline(never)]
#[track_caller]
fn dispatch<T: Send + 'static>(value: T) -> JoinHandle<T> {
    submit(async move {
        std::future::ready(()).await;
        value
    })
}
type B = Box<dyn FnOnce() + Send>;
#[inline(never)]
#[track_caller]
fn numbered(label: String, start: B, finish: B, id: [usize; 2]) -> JoinHandle<()> {
    submit(async move {
        black_box(&label);
        start();
        std::future::ready(()).await;
        finish();
        black_box(id);
    })
}
#[inline(never)]
#[track_caller]
fn simple(label: String, start: B, finish: B, id: [usize; 2]) -> JoinHandle<()> {
    submit(async move {
        black_box(&label);
        start();
        finish();
        black_box(id);
    })
}
fn main() {
    black_box(numbered as fn(_, _, _, _) -> _);
    black_box(simple as fn(_, _, _, _) -> _);
    black_box(dispatch::<(B, B, B, String)> as fn(_) -> _);
    black_box(dispatch::<(B, [usize; 7])> as fn(_) -> _);
    black_box(dispatch::<(String, B, B, [usize; 2])> as fn(_) -> _);
}
