//! RE-015 harness: futures_task::noop_waker as reached through FutureExt::now_or_never (MIT).
use futures_util::future::FutureExt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

struct Probe(usize);

impl Future for Probe {
    type Output = usize;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        let w = std::hint::black_box(cx.waker().clone());
        w.wake_by_ref();
        drop(w);
        Poll::Ready(self.0)
    }
}

fn main() {
    let n = std::env::args().count();
    let r = std::hint::black_box(Probe(n)).now_or_never();
    std::process::exit(r.unwrap_or(0) as i32);
}
