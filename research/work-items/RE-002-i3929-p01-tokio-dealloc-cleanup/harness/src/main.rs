use std::{hint::black_box, time::Duration};
use tokio::sync::oneshot::Receiver;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
async fn wait(delay: Duration) {
    tokio::time::sleep(delay).await;
}
async fn later(millis: u64) {
    wait(Duration::from_millis(millis)).await;
}
#[cfg(control)]
type Output = ();
#[cfg(not(control))]
type Output = std::convert::Infallible;
fn job(name: String, delay: Duration, receiver: Receiver<String>) -> impl std::future::Future<Output=Output> {
    async move {
        let result = receiver.await;
        later(delay.as_secs()).await;
        let _ = black_box((&name,&result));
        panic!("probe");
    }
}
type BoxSendFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
#[inline(never)]
fn execute(fut: BoxSendFuture) { drop(tokio::task::spawn(fut)); }
#[inline(never)]
fn panic_payload(e: tokio::task::JoinError) { if e.is_panic() { black_box(e.into_panic()); } }
fn main() {
    black_box(panic_payload as fn(_));
    black_box(std::ptr::drop_in_place::<tokio::runtime::Handle> as *const ());
    let (tx,rx) = carrier::channel();
    carrier::close(tx);
    execute(Box::pin(later(black_box(3))));
    drop(tokio::spawn(job(String::new(),Duration::ZERO,rx)));
}
