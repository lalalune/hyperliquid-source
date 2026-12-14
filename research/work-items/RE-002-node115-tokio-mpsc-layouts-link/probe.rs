use std::hint::black_box;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn exercise<const N: usize>(value: [u64; N]) {
    let (tx, mut rx) = mpsc::channel(black_box(64));
    let _ = black_box(tx.try_send(value));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(exercise::<1> as fn(_));
    black_box(exercise::<2> as fn(_));
    black_box(exercise::<3> as fn(_));
    black_box(exercise::<4> as fn(_));
    black_box(exercise::<5> as fn(_));
    black_box(exercise::<6> as fn(_));
    black_box(exercise::<8> as fn(_));
    black_box(exercise::<11> as fn(_));
    black_box(exercise::<22> as fn(_));
    black_box(exercise::<36> as fn(_));
    black_box(exercise::<47> as fn(_));
}
