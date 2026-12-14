use tokio::io::{AsyncRead, AsyncWrite};
use std::future::Future;
use std::hint::black_box;
use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};
use tokio::signal::unix::signal;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(TcpStream::poll_read as fn(_, _, _) -> _);
    black_box(TcpStream::poll_write as fn(_, _, _) -> _);
    black_box(TcpStream::poll_write_vectored as fn(_, _, _) -> _);
    black_box(tokio::net::TcpListener::poll_accept as fn(_, _) -> _);
    black_box(tokio::net::TcpListener::from_std as fn(_) -> _);
    black_box(tokio::time::interval as fn(_) -> _);
    black_box(tokio::time::Interval::poll_tick as fn(_, _) -> _);
    black_box(Runtime::new as fn() -> _);
    black_box(Builder::new_current_thread as fn() -> _);
    black_box(Builder::build as fn(_) -> _);
    black_box(Runtime::shutdown_timeout as fn(_, _) -> _);
    black_box(TcpStream::ready as fn(_, _) -> _);
    black_box(poll_ready as fn(_, _));
    black_box(TcpStream::poll_write_ready as fn(_, _) -> _);
    black_box(signal as fn(_) -> _);
    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        tokio::task::yield_now().await;
        let task = tokio::spawn(async {});
        black_box(task.id().to_string());
        let _ = task.await;
    });
}

async fn readiness(stream: &TcpStream) {
    let _ = stream.ready(tokio::io::Interest::READABLE).await;
}

fn poll_ready(stream: &TcpStream, cx: &mut std::task::Context<'_>) {
    let _ = std::pin::pin!(readiness(stream)).as_mut().poll(cx);
}
