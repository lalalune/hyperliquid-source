use std::future::Future;
use std::hint::black_box;
use std::task::Context;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::{Id, JoinError};
use tokio::time::{sleep, timeout, Sleep};

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn poll(sem: &Semaphore, cx: &mut Context<'_>, delay: Duration) {
    let _ = std::pin::pin!(sem.acquire()).as_mut().poll(cx);
    let _ = std::pin::pin!(sem.acquire_many(2)).as_mut().poll(cx);
    let gate = std::sync::Arc::new(Semaphore::new(5));
    let _ = std::pin::pin!(gate.clone().acquire_owned()).as_mut().poll(cx);
    let _ = std::pin::pin!(gate.acquire_many_owned(3)).as_mut().poll(cx);
    let lock = tokio::sync::Mutex::new(7);
    let _ = std::pin::pin!(lock.lock()).as_mut().poll(cx);
    let _ = std::pin::pin!(timeout(delay, sleep(delay))).as_mut().poll(cx);
}

fn show(err: &JoinError, id: Id, elapsed: tokio::time::error::Elapsed) {
    black_box(format!("{err} {err:?} {id:?} {elapsed}"));
}

fn main() {
    black_box(poll as fn(_, _, _));
    black_box(show as fn(_, _, _));
    black_box(<tokio::net::TcpStream as tokio::io::AsyncWrite>::poll_shutdown as fn(_, _) -> _);
    black_box(tokio::net::TcpStream::into_std as fn(_) -> _);
    black_box(tokio::net::TcpStream::into_split as fn(_) -> _);
    black_box(drop::<tokio::net::tcp::OwnedWriteHalf> as fn(_));
    black_box(drop::<tokio::net::TcpStream> as fn(_));
    black_box(tokio::task::block_in_place::<fn(), ()> as fn(_));
    black_box(Semaphore::close as fn(_));
    black_box(Semaphore::add_permits as fn(_, _));
    black_box(sleep as fn(_) -> _);
    black_box(Sleep::reset as fn(_, _));
}
