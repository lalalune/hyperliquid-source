use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::num::NonZeroU32;
use std::sync::Arc;
use tokio::sync::mpsc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct Buffer<const N: usize>(Vec<u8>, [u64; N]);

type Spare<T> = Option<Option<Option<Option<T>>>>;

#[repr(transparent)]
struct Frame<T>(ManuallyDrop<T>);
impl<T> Drop for Frame<T> {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.0); }
}

#[repr(C)]
struct Positive<T>(NonZeroU32, u64, T);

#[inline(never)]
fn exercise<T>(value: T) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _ = black_box(tx.send(value));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}

fn main() {
    black_box(owner::free as fn(_));
    black_box(exercise::<Positive<Arc<Vec<u8>>>> as fn(_));
    black_box(exercise::<Positive<Frame<[u64; 2]>>> as fn(_));
    black_box(exercise::<Frame<Buffer<8>>> as fn(_));
    black_box(exercise::<Frame<Buffer<19>>> as fn(_));
    black_box(exercise::<Frame<Spare<Buffer<5>>>> as fn(_));
    black_box(exercise::<Option<Frame<Spare<Spare<Buffer<44>>>>>> as fn(_));
}
