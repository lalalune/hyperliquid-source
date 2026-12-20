//! Layout and drop boundary for the three consensus queues.
//! Pair and users adapted from RE-008-node115-server-queues/meter.rs (MIT).
use messages::{Message, PeerView, Task, Words};
use std::{
    hint::black_box,
    mem::ManuallyDrop,
    sync::{atomic::AtomicU64, Arc},
};
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Name = &'static str;
struct Send<T>(mpsc::UnboundedSender<T>, Arc<AtomicU64>, Name, u64);
struct Recv<T>(mpsc::UnboundedReceiver<T>, Arc<AtomicU64>, Name);

#[inline(never)]
fn pair<T>(name: Name) -> (Send<T>, Recv<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let stats = Arc::new(AtomicU64::new(0));
    (Send(tx, stats.clone(), name, 5000), Recv(rx, stats, name))
}

#[inline(never)]
fn users<T>(
    tx: mpsc::UnboundedSender<T>,
    rx: mpsc::UnboundedReceiver<T>,
    a: &mut Vec<mpsc::UnboundedReceiver<T>>,
    b: &mut Vec<mpsc::UnboundedSender<T>>,
) {
    a.clear();
    b.clear();
    drop(rx);
    drop(tx);
}

// Keep a real destructor out of line, as in the earlier drain probe.
// Its argument stays opaque to avoid specializing the caller based
// on whether the particular destructor can retain a reference.
#[repr(transparent)]
struct Release<T>(ManuallyDrop<T>);

impl<T> Drop for Release<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: The private wrapper has no extraction or early release
        // operation. Its sole initialized field is dropped exactly here.
        unsafe { ManuallyDrop::drop(black_box(&mut self.0)) }
    }
}

fn main() {
    messages::channel_users();
    macro_rules! keep {
        ($($t:ty),*) => {$(
            black_box(pair::<$t> as fn(_)->_);
            black_box(users::<$t> as fn(_,_,_,_));
        )*}
    }
    keep!(
        String,
        u64,
        Release<PeerView>,
        Release<Task>,
        Words,
        Release<Message>,
        (u64, [u64; 4])
    );
}

#[cfg(test)]
mod cases;
