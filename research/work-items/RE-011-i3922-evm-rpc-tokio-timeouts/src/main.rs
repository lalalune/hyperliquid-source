#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::{future::Future, future::IntoFuture, pin::Pin, sync::Arc, time::Duration};
type Boxed = Pin<Box<dyn Future<Output = u8> + Send>>;
fn timeout_fn<F: IntoFuture>(_: &F) -> fn(Duration, F) -> tokio::time::Timeout<F::IntoFuture> { tokio::time::timeout::<F> }
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _g = rt.enter();
    let d = Duration::from_secs(std::env::args().count() as u64);
    let f: Boxed = Box::pin(async { 1u8 });
    let a = std::hint::black_box(timeout_fn(&f))(d, f);
    std::hint::black_box(&a);
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let acq = sem.clone().acquire_owned();
    let b = std::hint::black_box(timeout_fn(&acq))(d, acq);
    std::hint::black_box(&b);
}
