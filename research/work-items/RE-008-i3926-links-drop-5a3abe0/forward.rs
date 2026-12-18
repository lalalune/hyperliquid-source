// Object-only probe of channel ownership. The poll body deliberately stops
// at the input value and borrowed resources. No forwarding is performed.
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
#[repr(C)]
pub struct Input {
    end: mpsc::UnboundedReceiver<Vec<u8>>,
    counter: Arc<AtomicU64>,
    extra: [u64; 2],
}
#[repr(C)]
pub struct Output<T> {
    end: mpsc::UnboundedSender<T>,
    counter: Arc<AtomicU64>,
    extra: [u64; 3],
}
#[repr(C)]
pub struct Pair<T> {
    numbered: Output<Numbered<T>>,
    plain: Output<T>,
}
impl Input {
    async fn next(&mut self) -> Option<Vec<u8>> {
        let item = self.end.recv().await;
        if item.is_some() {
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
        item
    }
}
#[no_mangle]
pub fn forward(
    mut rx: Input,
    net: Arc<Network>,
    frames: Pair<Frame>,
    buffers: Pair<Bytes>,
    key: u64,
) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async move {
        while let Some(value) = rx.next().await {
            black_box((&net, &frames, &buffers, key, value));
        }
    })
}
#[inline(never)]
fn retain<T>(a: T, b: &mut Vec<T>, c: &mut Option<T>) {
    b.clear();
    *c = None;
    drop(a)
}
pub fn run() {
    black_box(other as fn(_, _, _, _));
    black_box(forward as fn(_, _, _, _, _) -> _);
    black_box(retain::<Input> as fn(_, _, _));
    black_box(retain::<Pair<Frame>> as fn(_, _, _));
    black_box(retain::<Pair<Bytes>> as fn(_, _, _));
    black_box(retain::<Output<Frame>> as fn(_, _, _));
    black_box(retain::<Output<Bytes>> as fn(_, _, _));
    black_box(retain::<Output<Numbered<Bytes>>> as fn(_, _, _));
}
#[no_mangle]
pub fn other(a: Output<Numbered<Bytes>>, b: Output<Bytes>, c: Pair<Bytes>, d: Input) {
    black_box((&a, &b, &c, &d));
}
