use std::hint::black_box;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Frame<const N: usize>([u64; N]);
impl<const N: usize> Drop for Frame<N> {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.0); }
}

#[repr(C)]
struct Prefix([u64; 2], Frame<2>);

#[inline(never)]
fn exercise<T>(value: T) {
    let (tx, mut rx) = mpsc::channel(black_box(64));
    let _ = black_box(tx.try_send(value));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(exercise::<[u64; 5]> as fn(_));
    black_box(exercise::<f64> as fn(_));
    black_box(exercise::<Frame<2>> as fn(_));
    black_box(exercise::<Prefix> as fn(_));
}
