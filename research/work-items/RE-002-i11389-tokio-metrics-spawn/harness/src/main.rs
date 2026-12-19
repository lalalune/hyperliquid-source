//! RE-002 #11389 (project-authored, MIT): tokio 1.53.1 `tokio::task::spawn` of a metrics wrapper around a boxed
//! task, plain and wrapped in tracing 0.1.41 `Instrumented`, as node #115 spawns its supervised workers.
use core::future::Future;
use core::hint::black_box;
use core::pin::Pin;
use core::task::{Context, Poll};
use hl_mstub::Measured;
use tracing::Instrument;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Pending once, then ready.
pub struct Y(bool);
impl Future for Y {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 { return Poll::Ready(()); }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[inline(never)]
fn task(n: u64) -> Task {
    Box::pin(async move {
        Y(false).await;
        black_box(n);
    })
}

#[inline(never)]
fn plain(t: Task) {
    let state = hl_mstub::new_state();
    drop(tokio::spawn(Measured { task: t, polled: false, last: 0, state, pin: core::marker::PhantomPinned }));
}

#[inline(never)]
fn traced(t: Task, name: &str) {
    let state = hl_mstub::new_state();
    let t = t.instrument(tracing::info_span!(target: "base::lu", "tokio_spawn_forever", discriminant = name));
    drop(tokio::spawn(Measured { task: t, polled: false, last: 0, state, pin: core::marker::PhantomPinned }));
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).build().unwrap();
    let n = black_box(std::env::args().count() as u64);
    let _guard = rt.enter();
    black_box(hl_mstub::offsets());
    hl_mstub::release(hl_mstub::new_state());
    plain(task(n));
    traced(task(n), "w");
}
