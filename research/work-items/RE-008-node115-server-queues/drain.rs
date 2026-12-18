use std::{hint::black_box, mem::ManuallyDrop};
use tokio::sync::mpsc;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Packet<const N: usize>(Vec<u8>, [u64; N]);
type Four<T> = Option<Option<Option<Option<T>>>>;
#[repr(transparent)]
struct Body<T>(ManuallyDrop<T>);
impl<T> Drop for Body<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // Only this Drop implementation releases the field.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
#[inline(never)]
fn open<T>(v: T) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let _ = black_box(tx.send(v));
    let _ = black_box(rx.try_recv());
    drop(black_box(tx));
}
fn main() {
    black_box(open::<Body<Four<Packet<5>>>> as fn(_));
    black_box(open::<Body<Packet<19>>> as fn(_));
    black_box(open::<Body<Four<Four<Packet<44>>>>> as fn(_));
}
