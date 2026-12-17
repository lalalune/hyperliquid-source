use std::hint::black_box;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn open<const N: usize>() {
    let (tx, rx) = mpsc::unbounded_channel::<[u64; N]>();
    drop(black_box(tx.clone()));
    drop(black_box(tx));
    drop(black_box(rx));
}

fn main() {
    black_box(mpsc::channel::<[u64; 3]>(black_box(32)));
    black_box(open::<1> as fn());
    black_box(open::<3> as fn());
    black_box(open::<4> as fn());
    black_box(open::<5> as fn());
    black_box(open::<11> as fn());
    black_box(open::<36> as fn());
}
