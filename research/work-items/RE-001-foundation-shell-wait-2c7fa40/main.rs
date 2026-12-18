//! Static layout probe. The worker is an opaque boundary and is never executed.
#![forbid(unsafe_code)]
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll},
};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub struct Request {
    flag: u8,
    path: String,
}

#[inline(never)]
fn worker(req: Request) -> Option<Box<String>> {
    black_box(req);
    None
}

#[inline(never)]
fn finish(name: &&str, result: tokio::task::JoinError) -> Option<Box<String>> {
    Some(Box::new(format!("{name}: {result}")))
}

async fn blocking<F: FnOnce() -> Option<Box<String>> + Send + 'static>(
    f: F,
    name: &'static str,
) -> Option<Box<String>> {
    let joined = tokio::task::spawn_blocking(f).await;
    joined.unwrap_or_else(|e| finish(&name, e))
}

async fn wait_inner(req: &Request) -> Option<Box<String>> {
    let item = req.clone();
    blocking(move || worker(item), "async_wait_inner").await
}

async fn wait(req: Request) -> Option<Box<String>> {
    wait_inner(&req).await
}

#[inline(never)]
fn poll<F: Future<Output = Option<Box<String>>>>(
    state: Pin<&mut F>,
    cx: &mut Context<'_>,
) -> Poll<Option<Box<String>>> {
    state.poll(cx)
}

fn keep<F: Future<Output = Option<Box<String>>>>(f: F) {
    black_box(poll::<F> as *const ());
    drop(black_box(f));
}
fn main() {
    let req = Request {
        path: String::new(),
        flag: 0,
    };

    keep(wait(req));
}
