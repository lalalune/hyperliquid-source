use std::hint::black_box;
use std::sync::Arc;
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

#[repr(C)]
struct OwnedTail([u64; 2], Arc<Vec<u8>>);
#[repr(C)]
struct OwnedHead(Arc<Vec<u8>>, [u64; 2]);

#[inline(never)]
fn exercise<T>(value: T) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _ = black_box(tx.send(value));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(owner::free as fn(_));
    black_box(exercise::<[u64; 5]> as fn(_));
    black_box(exercise::<f64> as fn(_));
    black_box(exercise::<OwnedTail> as fn(_));
    black_box(exercise::<OwnedHead> as fn(_));
    black_box(exercise::<Arc<Vec<u8>>> as fn(_));
    black_box(exercise::<Frame<2>> as fn(_));
    black_box(exercise::<Prefix> as fn(_));
    black_box(exercise::<Frame<8>> as fn(_));
    black_box(exercise::<Frame<11>> as fn(_));
    black_box(exercise::<Frame<22>> as fn(_));
    black_box(exercise::<Frame<36>> as fn(_));
}
