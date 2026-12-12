use std::future::Future;
use std::hint::black_box;
use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};
use tokio::signal::unix::signal;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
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
        exercise_timers().await;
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

async fn exercise_timers() {
    use std::time::Duration;
    use tokio::time::{interval, sleep, timeout, Instant, Sleep};
    let wait = Duration::from_millis(black_box(2));
    let mut pulse = black_box(interval(wait));
    let mut timer = std::pin::pin!(sleep(wait));
    black_box(Sleep::reset as fn(_, _));
    timer.as_mut().reset(Instant::now() + wait);
    let _ = black_box(timeout(wait, timer).await);
    let _ = black_box(pulse.tick().await);
}
