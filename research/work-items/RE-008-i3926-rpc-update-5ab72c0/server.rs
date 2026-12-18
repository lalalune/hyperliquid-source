// MIT. The last input word is passed through unchanged.
use std::sync::{atomic::AtomicUsize, Arc};
type Sender<T> = (
    mpsc::UnboundedSender<T>,
    Arc<AtomicUsize>,
    &'static str,
    usize,
);
type Receiver<T> = (mpsc::UnboundedReceiver<T>, Arc<AtomicUsize>, &'static str);
#[inline(never)]
fn channel<T>(name: &'static str, parameter: usize) -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    ((tx, count.clone(), name, parameter), (rx, count, name))
}
fn main() {
    black_box(std::ptr::drop_in_place::<mpsc::UnboundedSender<Stored>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<mpsc::UnboundedReceiver<Stored>> as unsafe fn(_));
    black_box(channel::<Stored> as fn(_, _) -> _);
}
