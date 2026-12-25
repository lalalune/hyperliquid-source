#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::sync::atomic::Ordering;
use std::task::Waker;

use wake_elapsed::ElapsedWaker;

fn main() {
    let inner = ElapsedWaker::new(1);
    let waker = Waker::from(inner.clone());
    inner.waker.register(&waker);
    waker.wake_by_ref();
    waker.wake();
    println!("{} {}", inner.elapsed_nanos.load(Ordering::SeqCst), inner.unread);
}
