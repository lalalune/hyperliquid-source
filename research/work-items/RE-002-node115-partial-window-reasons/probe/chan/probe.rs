// Tokio channel probe for the 0x2c8dca0 partial window; compiled by build-chan.sh and never run.
// The queue payload is a 24-byte Vec<u8>/String layout (capacity first, niche above isize::MAX).
use std::hint::black_box;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn exercise<T>(value: T) {
    let (tx, mut rx) = mpsc::channel(black_box(64));
    let _ = black_box(tx.try_send(value));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(exercise::<Vec<u8>> as fn(_));
    black_box(exercise::<String> as fn(_));
}
